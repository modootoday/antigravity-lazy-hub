#!/usr/bin/env node
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import { pipeline } from "node:stream/promises";
import { Readable } from "node:stream";
import { fileURLToPath } from "node:url";

import {
  digestsEqual,
  sha256File,
  verifyArchiveChecksum,
} from "../lib/checksum.mjs";
import {
  buildReleaseAsset,
  getCacheDir,
  resolveTarget,
} from "../lib/platform.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkg = JSON.parse(
  fs.readFileSync(path.join(__dirname, "..", "package.json"), "utf8"),
);

const MAX_REDIRECT_HOPS = 10;
const REDIRECT_STATUS_CODES = new Set([301, 302, 303, 307, 308]);
const DEFAULT_MAX_RETRIES = 2;
const DEFAULT_RETRY_BASE_DELAY_MS = 250;

function sleepWithAbort(ms, signal) {
  if (signal?.aborted) {
    return Promise.reject(
      signal.reason ??
        new DOMException("The operation was aborted.", "AbortError"),
    );
  }
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer);
      reject(
        signal.reason ??
          new DOMException("The operation was aborted.", "AbortError"),
      );
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener?.("abort", onAbort);
      resolve();
    }, ms);
    if (typeof timer.unref === "function") {
      timer.unref();
    }
    signal?.addEventListener?.("abort", onAbort, { once: true });
  });
}

export async function fetchHttpsWithManualRedirects(
  url,
  {
    signal,
    maxRedirects = MAX_REDIRECT_HOPS,
    fetchImpl = fetch,
    maxRetries = DEFAULT_MAX_RETRIES,
    retryBaseDelayMs = DEFAULT_RETRY_BASE_DELAY_MS,
  } = {},
) {
  let currentUrl = new URL(url);
  if (currentUrl.protocol !== "https:") {
    throw new Error(`Refusing non-HTTPS URL: ${currentUrl.href}`);
  }

  let retryAttempt = 0;
  for (let hop = 0; hop <= maxRedirects; ) {
    let res;
    try {
      res = await fetchImpl(currentUrl.href, {
        redirect: "manual",
        signal,
      });
    } catch (err) {
      if (
        signal?.aborted ||
        err?.name === "AbortError" ||
        retryAttempt >= maxRetries
      ) {
        throw err;
      }
      const delayMs = retryBaseDelayMs * 2 ** retryAttempt;
      retryAttempt += 1;
      await sleepWithAbort(delayMs, signal);
      continue;
    }

    if (res.status >= 500 && res.status <= 599 && retryAttempt < maxRetries) {
      await res.body?.cancel().catch(() => {});
      const delayMs = retryBaseDelayMs * 2 ** retryAttempt;
      retryAttempt += 1;
      await sleepWithAbort(delayMs, signal);
      continue;
    }

    if (
      REDIRECT_STATUS_CODES.has(res.status) ||
      res.type === "opaqueredirect"
    ) {
      await res.body?.cancel().catch(() => {});
      if (hop >= maxRedirects) {
        throw new Error(`Too many redirects (>${maxRedirects}) fetching ${url}`);
      }
      const location = res.headers?.get?.("location");
      if (!location) {
        throw new Error(
          `Redirect response (${res.status}) missing Location header for ${currentUrl.href}`,
        );
      }
      const nextUrl = new URL(location, currentUrl);
      if (nextUrl.protocol !== "https:") {
        throw new Error(
          `Refusing non-HTTPS redirect from ${currentUrl.href} to ${nextUrl.href}`,
        );
      }
      currentUrl = nextUrl;
      hop += 1;
      continue;
    }

    return res;
  }

  throw new Error(`Too many redirects (>${maxRedirects}) fetching ${url}`);
}

async function closeWriteStream(stream) {
  if (!stream || stream.closed) {
    return;
  }
  await new Promise((resolve) => {
    let settled = false;
    const done = () => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timer);
      resolve();
    };
    const timer = setTimeout(done, 500);
    if (typeof timer.unref === "function") {
      timer.unref();
    }
    stream.once("close", done);
    if (!stream.destroyed) {
      stream.destroy();
    } else {
      setImmediate(done);
    }
  });
}

async function downloadText(
  url,
  { signal = AbortSignal.timeout(30_000), fetchImpl = fetch } = {},
) {
  const res = await fetchHttpsWithManualRedirects(url, { signal, fetchImpl });
  if (!res.ok) {
    await res.body?.cancel().catch(() => {});
    throw new Error(`Failed to fetch ${url}: HTTP ${res.status}`);
  }
  return res.text();
}

async function downloadFile(
  url,
  destPath,
  onStreamCreated = null,
  { signal = AbortSignal.timeout(30_000), fetchImpl = fetch } = {},
) {
  const res = await fetchHttpsWithManualRedirects(url, { signal, fetchImpl });
  if (!res.ok || !res.body) {
    await res.body?.cancel().catch(() => {});
    throw new Error(`Failed to download ${url}: HTTP ${res.status}`);
  }
  const writeStream = fs.createWriteStream(destPath);
  if (typeof onStreamCreated === "function") {
    onStreamCreated(writeStream);
  }
  try {
    await pipeline(Readable.fromWeb(res.body), writeStream);
  } catch (err) {
    await res.body?.cancel().catch(() => {});
    await closeWriteStream(writeStream);
    throw err;
  }
}

function runCommand(command, args) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      stdio: ["ignore", "ignore", "pipe"],
      windowsHide: true,
    });
    let stderr = "";
    child.stderr.on("data", (chunk) => {
      stderr += chunk.toString("utf8");
    });
    child.on("error", reject);
    child.on("close", (code) => {
      if (code === 0) {
        resolve();
      } else {
        reject(
          new Error(
            `${command} exited with code ${code}: ${stderr.trim() || "unknown error"}`,
          ),
        );
      }
    });
  });
}

async function extractArchive(archivePath, outDir, targetInfo) {
  if (targetInfo.archiveExt === ".tar.gz") {
    await runCommand("tar", ["-xzf", archivePath, "-C", outDir]);
    return;
  }

  if (targetInfo.isWindows) {
    try {
      await runCommand("tar", ["-xf", archivePath, "-C", outDir]);
      return;
    } catch {
      const escapedArchive = archivePath.replaceAll("'", "''");
      const escapedOut = outDir.replaceAll("'", "''");
      await runCommand("powershell.exe", [
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        `Expand-Archive -LiteralPath '${escapedArchive}' -DestinationPath '${escapedOut}' -Force`,
      ]);
      return;
    }
  }

  throw new Error(`Unsupported archive extension "${targetInfo.archiveExt}".`);
}

const LOCK_ERROR_CODES = new Set(["EPERM", "EACCES", "EEXIST", "EBUSY"]);
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

function parseSha256Sidecar(text) {
  if (typeof text !== "string") {
    return null;
  }
  const trimmed = text.trim();
  return SHA256_HEX_RE.test(trimmed) ? trimmed : null;
}

export function isTrustedRegularStat(stat, platform = process.platform) {
  if (!stat || stat.isSymbolicLink() || !stat.isFile()) {
    return false;
  }
  if (platform !== "win32" && (stat.mode & 0o022) !== 0) {
    return false;
  }
  return true;
}

async function writeSha256Sidecar(
  binaryPath,
  digest,
  { platform = process.platform } = {},
) {
  const normalized = digest.toLowerCase();
  if (!SHA256_HEX_RE.test(normalized)) {
    throw new Error(`Invalid SHA-256 digest for sidecar: "${digest}".`);
  }
  const sidecarPath = `${binaryPath}.sha256`;
  const sidecarTmp = `${sidecarPath}.tmp-${crypto.randomBytes(12).toString("hex")}`;
  await fsp.writeFile(sidecarTmp, `${normalized}\n`, {
    encoding: "utf8",
    mode: 0o644,
  });
  try {
    await fsp.rename(sidecarTmp, sidecarPath);
  } catch (err) {
    const code = err && typeof err === "object" ? err.code : undefined;
    if (LOCK_ERROR_CODES.has(code)) {
      const existingStat = await fsp.lstat(sidecarPath).catch(() => null);
      if (isTrustedRegularStat(existingStat, platform)) {
        const existingRaw = await fsp.readFile(sidecarPath, "utf8").catch(() => "");
        const existingDigest = parseSha256Sidecar(existingRaw);
        if (existingDigest && digestsEqual(existingDigest, normalized)) {
          await fsp.rm(sidecarTmp, { force: true });
          return;
        }
      }
    }
    await fsp.rm(sidecarTmp, { force: true }).catch(() => {});
    throw err;
  }
}

async function verifyCachedBinary(binaryPath, platform = process.platform) {
  let stat;
  try {
    stat = await fsp.lstat(binaryPath);
  } catch (err) {
    if (err && typeof err === "object" && err.code === "ENOENT") {
      return { valid: false, untrusted: false, reason: "missing" };
    }
    throw err;
  }
  if (!isTrustedRegularStat(stat, platform)) {
    return {
      valid: false,
      untrusted: true,
      reason: "symlink, non-file, or group/world-writable",
    };
  }

  const sidecarPath = `${binaryPath}.sha256`;
  const sidecarStat = await fsp.lstat(sidecarPath).catch(() => null);
  if (!isTrustedRegularStat(sidecarStat, platform)) {
    return {
      valid: false,
      untrusted: true,
      reason: "missing or untrusted SHA-256 sidecar",
    };
  }

  const sidecarRaw = await fsp.readFile(sidecarPath, "utf8").catch(() => "");
  const expectedDigest = parseSha256Sidecar(sidecarRaw);
  if (!expectedDigest) {
    return {
      valid: false,
      untrusted: true,
      reason: "invalid SHA-256 sidecar",
    };
  }

  const actualDigest = await sha256File(binaryPath);
  if (!digestsEqual(actualDigest, expectedDigest)) {
    return {
      valid: false,
      untrusted: true,
      reason: "SHA-256 sidecar mismatch",
    };
  }

  return { valid: true, untrusted: false, reason: "ok" };
}

export async function installStagedBinary(
  stagedBinary,
  binaryPath,
  { renameFn = fsp.rename, platform = process.platform } = {},
) {
  const stagedDigest = await sha256File(stagedBinary);
  try {
    await renameFn(stagedBinary, binaryPath);
    await writeSha256Sidecar(binaryPath, stagedDigest, { platform });
    return binaryPath;
  } catch (err) {
    const code = err && typeof err === "object" ? err.code : undefined;
    if (!LOCK_ERROR_CODES.has(code)) {
      throw err;
    }

    const existingStat = await fsp.lstat(binaryPath).catch(() => null);
    if (!isTrustedRegularStat(existingStat, platform)) {
      throw err;
    }

    const existingDigest = await sha256File(binaryPath);
    if (!digestsEqual(stagedDigest, existingDigest)) {
      throw err;
    }

    const sidecarPath = `${binaryPath}.sha256`;
    const sidecarStat = await fsp.lstat(sidecarPath).catch(() => null);
    let sidecarMatches = false;
    if (isTrustedRegularStat(sidecarStat, platform)) {
      const existingSidecar = parseSha256Sidecar(
        await fsp.readFile(sidecarPath, "utf8").catch(() => ""),
      );
      sidecarMatches = Boolean(
        existingSidecar && digestsEqual(existingSidecar, stagedDigest),
      );
    }
    if (!sidecarMatches) {
      await writeSha256Sidecar(binaryPath, stagedDigest, { platform });
    }

    await fsp.rm(stagedBinary, { force: true });
    return binaryPath;
  }
}

export async function ensureBinary({
  env = process.env,
  platform = process.platform,
  arch = process.arch,
  version = pkg.version,
  fetchImpl = fetch,
} = {}) {
  if (Object.hasOwn(env, "AGY_LAZY_BIN")) {
    const override = env.AGY_LAZY_BIN?.trim() ?? "";
    if (!override) {
      throw new Error("AGY_LAZY_BIN is set but empty.");
    }
    const linkStat = await fsp.lstat(override).catch(() => null);
    if (!linkStat || (!linkStat.isFile() && !linkStat.isSymbolicLink())) {
      throw new Error(`AGY_LAZY_BIN does not exist or is not a file: ${override}`);
    }
    const targetStat = linkStat.isSymbolicLink()
      ? await fsp.stat(override).catch(() => null)
      : linkStat;
    if (!targetStat || !targetStat.isFile()) {
      throw new Error(`AGY_LAZY_BIN does not exist or is not a file: ${override}`);
    }
    if (platform !== "win32" && (targetStat.mode & 0o022) !== 0) {
      throw new Error(
        `Refusing group/world-writable AGY_LAZY_BIN on POSIX: ${override}`,
      );
    }
    return override;
  }

  const targetInfo = resolveTarget({
    platform,
    arch,
    libc: env.AGY_LAZY_LIBC,
  });
  const asset = buildReleaseAsset(version, targetInfo, { env });
  const cacheRoot = getCacheDir({ env, platform });
  const installDir = path.join(cacheRoot, asset.tag, targetInfo.target);
  const binaryPath = path.join(installDir, targetInfo.binaryName);

  const cacheCheck = await verifyCachedBinary(binaryPath, platform);
  if (cacheCheck.valid) {
    return binaryPath;
  }
  if (cacheCheck.untrusted) {
    process.stderr.write(
      `[agy-lazy] Removing untrusted cached binary (${cacheCheck.reason}): ${binaryPath}\n`,
    );
    await fsp.rm(binaryPath, { recursive: true, force: true });
    await fsp.rm(`${binaryPath}.sha256`, { recursive: true, force: true });
  }

  await fsp.mkdir(cacheRoot, { recursive: true });
  const tempDir = await fsp.mkdtemp(path.join(cacheRoot, "tmp-"));
  let activeWriteStream = null;

  try {
    const archivePath = path.join(tempDir, asset.archiveName);
    const extractDir = path.join(tempDir, "extract");
    await fsp.mkdir(extractDir, { recursive: true });

    process.stderr.write(
      `[agy-lazy] Downloading ${asset.archiveName}...\n`,
    );
    const downloadController = new AbortController();
    const downloadTimer = setTimeout(() => {
      downloadController.abort(new Error("Download timed out after 30000ms"));
    }, 30_000);
    if (typeof downloadTimer.unref === "function") {
      downloadTimer.unref();
    }
    let checksumResult;
    let archiveResult;
    try {
      [checksumResult, archiveResult] = await Promise.allSettled([
        downloadText(asset.checksumsUrl, {
          signal: downloadController.signal,
          fetchImpl,
        }).catch((err) => {
          downloadController.abort(err);
          throw err;
        }),
        downloadFile(
          asset.archiveUrl,
          archivePath,
          (stream) => {
            activeWriteStream = stream;
          },
          { signal: downloadController.signal, fetchImpl },
        ).catch((err) => {
          downloadController.abort(err);
          throw err;
        }),
      ]);
    } finally {
      clearTimeout(downloadTimer);
    }
    if (checksumResult.status === "rejected") {
      throw checksumResult.reason;
    }
    if (archiveResult.status === "rejected") {
      throw archiveResult.reason;
    }
    const checksumsText = checksumResult.value;

    await verifyArchiveChecksum(archivePath, asset.archiveName, checksumsText);
    await extractArchive(archivePath, extractDir, targetInfo);

    const extractedBinary = path.join(
      extractDir,
      asset.extractDirName,
      targetInfo.binaryName,
    );
    const extractedStat = await fsp.stat(extractedBinary).catch(() => null);
    if (!extractedStat || !extractedStat.isFile()) {
      throw new Error(
        `Archive "${asset.archiveName}" did not contain expected binary "${asset.extractDirName}/${targetInfo.binaryName}".`,
      );
    }

    if (!targetInfo.isWindows) {
      await fsp.chmod(extractedBinary, 0o755);
    }

    await fsp.mkdir(installDir, { recursive: true });
    const stagedBinary = path.join(
      installDir,
      `${targetInfo.binaryName}.tmp-${crypto.randomBytes(12).toString("hex")}`,
    );
    await fsp.copyFile(extractedBinary, stagedBinary);
    if (!targetInfo.isWindows) {
      await fsp.chmod(stagedBinary, 0o755);
    }
    try {
      await installStagedBinary(stagedBinary, binaryPath, { platform });
    } catch (err) {
      await fsp.rm(stagedBinary, { force: true });
      throw err;
    }

    return binaryPath;
  } finally {
    await closeWriteStream(activeWriteStream);
    await fsp.rm(tempDir, { recursive: true, force: true });
  }
}

function execPassthrough(binaryPath, args) {
  return new Promise((resolve, reject) => {
    const child = spawn(binaryPath, args, {
      stdio: "inherit",
    });

    const signals =
      process.platform === "win32"
        ? ["SIGINT", "SIGTERM"]
        : ["SIGINT", "SIGTERM", "SIGHUP"];
    const handlers = signals.map((sig) => {
      const handler = () => {
        if (!child.killed) {
          child.kill(sig);
        }
      };
      process.on(sig, handler);
      return [sig, handler];
    });

    const cleanup = () => {
      for (const [sig, handler] of handlers) {
        process.removeListener(sig, handler);
      }
    };

    child.on("error", (err) => {
      cleanup();
      reject(err);
    });

    child.on("close", (code, signal) => {
      cleanup();
      if (signal) {
        process.kill(process.pid, signal);
        resolve(128);
        return;
      }
      resolve(code ?? 1);
    });
  });
}

function isMainModule() {
  if (!process.argv[1]) {
    return false;
  }
  try {
    return (
      fs.realpathSync(path.resolve(process.argv[1])) ===
      fs.realpathSync(fileURLToPath(import.meta.url))
    );
  } catch {
    return path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
  }
}

if (isMainModule()) {
  try {
    const binaryPath = await ensureBinary();
    const exitCode = await execPassthrough(binaryPath, process.argv.slice(2));
    process.exitCode = exitCode;
  } catch (err) {
    process.stderr.write(`[agy-lazy] ${err instanceof Error ? err.message : String(err)}\n`);
    process.exitCode = 1;
  }
}
