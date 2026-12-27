#!/usr/bin/env node
import { spawn } from "node:child_process";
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

export async function fetchHttpsWithManualRedirects(
  url,
  { signal, maxRedirects = MAX_REDIRECT_HOPS, fetchImpl = fetch } = {},
) {
  let currentUrl = new URL(url);
  if (currentUrl.protocol !== "https:") {
    throw new Error(`Refusing non-HTTPS URL: ${currentUrl.href}`);
  }

  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    const res = await fetchImpl(currentUrl.href, {
      redirect: "manual",
      signal,
    });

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

export async function installStagedBinary(
  stagedBinary,
  binaryPath,
  { renameFn = fsp.rename } = {},
) {
  try {
    await renameFn(stagedBinary, binaryPath);
    return binaryPath;
  } catch (err) {
    const code = err && typeof err === "object" ? err.code : undefined;
    if (!LOCK_ERROR_CODES.has(code)) {
      throw err;
    }

    const existingStat = await fsp.stat(binaryPath).catch(() => null);
    if (!existingStat || !existingStat.isFile()) {
      throw err;
    }

    const [stagedDigest, existingDigest] = await Promise.all([
      sha256File(stagedBinary),
      sha256File(binaryPath),
    ]);
    if (!digestsEqual(stagedDigest, existingDigest)) {
      throw err;
    }

    await fsp.rm(stagedBinary, { force: true });
    return binaryPath;
  }
}

async function ensureBinary() {
  if (Object.hasOwn(process.env, "AGY_LAZY_BIN")) {
    const override = process.env.AGY_LAZY_BIN?.trim() ?? "";
    if (!override) {
      throw new Error("AGY_LAZY_BIN is set but empty.");
    }
    const stat = await fsp.stat(override).catch(() => null);
    if (!stat || !stat.isFile()) {
      throw new Error(`AGY_LAZY_BIN does not exist or is not a file: ${override}`);
    }
    return override;
  }

  const targetInfo = resolveTarget({
    platform: process.platform,
    arch: process.arch,
    libc: process.env.AGY_LAZY_LIBC,
  });
  const asset = buildReleaseAsset(pkg.version, targetInfo);
  const cacheRoot = getCacheDir();
  const installDir = path.join(cacheRoot, asset.tag, targetInfo.target);
  const binaryPath = path.join(installDir, targetInfo.binaryName);

  const cachedStat = await fsp.stat(binaryPath).catch(() => null);
  if (cachedStat && cachedStat.isFile()) {
    return binaryPath;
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
          { signal: downloadController.signal },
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
    const stagedBinary = path.join(installDir, `${targetInfo.binaryName}.tmp-${process.pid}`);
    await fsp.copyFile(extractedBinary, stagedBinary);
    if (!targetInfo.isWindows) {
      await fsp.chmod(stagedBinary, 0o755);
    }
    try {
      await installStagedBinary(stagedBinary, binaryPath);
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
