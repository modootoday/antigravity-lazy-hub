#!/usr/bin/env node
import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import { pipeline } from "node:stream/promises";
import { Readable, Transform } from "node:stream";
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
const MAX_RETRY_AFTER_MS = 30_000;
export const DOWNLOAD_TIMEOUT_MS = 120_000;
export const MAX_SHA256SUMS_BYTES = 1024 * 1024;
export const MAX_ARCHIVE_BYTES = 256 * 1024 * 1024;

export function parseRetryAfterMs(headerValue, nowMs = Date.now()) {
  if (typeof headerValue !== "string") {
    return null;
  }
  const trimmed = headerValue.trim();
  if (!trimmed) {
    return null;
  }
  if (/^\d+$/.test(trimmed)) {
    const seconds = Number(trimmed);
    if (Number.isFinite(seconds) && seconds >= 0) {
      return Math.min(seconds * 1000, MAX_RETRY_AFTER_MS);
    }
  }
  const parsedDate = Date.parse(trimmed);
  if (Number.isFinite(parsedDate)) {
    return Math.min(Math.max(0, parsedDate - nowMs), MAX_RETRY_AFTER_MS);
  }
  return null;
}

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
  if (currentUrl.username || currentUrl.password) {
    throw new Error(`Refusing URL with credentials: ${currentUrl.origin}`);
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

    if (
      (res.status === 429 || (res.status >= 500 && res.status <= 599)) &&
      retryAttempt < maxRetries
    ) {
      const retryAfterMs =
        res.status === 429
          ? parseRetryAfterMs(res.headers?.get?.("retry-after"))
          : null;
      await res.body?.cancel().catch(() => {});
      const delayMs =
        retryAfterMs !== null
          ? retryAfterMs
          : retryBaseDelayMs * 2 ** retryAttempt;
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
      if (nextUrl.username || nextUrl.password) {
        throw new Error(
          `Refusing redirect to URL with credentials: ${nextUrl.origin}`,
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

function checkContentLengthCap(res, maxBytes, label, url) {
  const rawLen = res.headers?.get?.("content-length");
  if (typeof rawLen !== "string" || !rawLen.trim()) {
    return;
  }
  const len = Number(rawLen.trim());
  if (Number.isFinite(len) && len > maxBytes) {
    throw new Error(
      `${label} from ${url} exceeds ${maxBytes} bytes (Content-Length: ${len}).`,
    );
  }
}

async function downloadText(
  url,
  {
    signal = AbortSignal.timeout(DOWNLOAD_TIMEOUT_MS),
    fetchImpl = fetch,
    maxBytes = MAX_SHA256SUMS_BYTES,
  } = {},
) {
  const res = await fetchHttpsWithManualRedirects(url, { signal, fetchImpl });
  if (!res.ok) {
    await res.body?.cancel().catch(() => {});
    throw new Error(`Failed to fetch ${url}: HTTP ${res.status}`);
  }
  try {
    checkContentLengthCap(res, maxBytes, "Response", url);
  } catch (err) {
    await res.body?.cancel().catch(() => {});
    throw err;
  }
  if (res.body && typeof res.body.getReader === "function") {
    const reader = res.body.getReader();
    const chunks = [];
    let totalBytes = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) {
          break;
        }
        const buf = Buffer.from(
          value.buffer,
          value.byteOffset,
          value.byteLength,
        );
        totalBytes += buf.byteLength;
        if (totalBytes > maxBytes) {
          await reader.cancel().catch(() => {});
          throw new Error(
            `Response from ${url} exceeds ${maxBytes} bytes limit.`,
          );
        }
        chunks.push(buf);
      }
    } finally {
      reader.releaseLock();
    }
    return Buffer.concat(chunks, totalBytes).toString("utf8");
  }
  const text = await res.text();
  if (Buffer.byteLength(text, "utf8") > maxBytes) {
    throw new Error(`Response from ${url} exceeds ${maxBytes} bytes limit.`);
  }
  return text;
}

async function downloadFile(
  url,
  destPath,
  onStreamCreated = null,
  {
    signal = AbortSignal.timeout(DOWNLOAD_TIMEOUT_MS),
    fetchImpl = fetch,
    maxBytes = MAX_ARCHIVE_BYTES,
  } = {},
) {
  const res = await fetchHttpsWithManualRedirects(url, { signal, fetchImpl });
  if (!res.ok || !res.body) {
    await res.body?.cancel().catch(() => {});
    throw new Error(`Failed to download ${url}: HTTP ${res.status}`);
  }
  try {
    checkContentLengthCap(res, maxBytes, "Archive", url);
  } catch (err) {
    await res.body?.cancel().catch(() => {});
    throw err;
  }
  let totalBytes = 0;
  const byteLimiter = new Transform({
    transform(chunk, _encoding, callback) {
      totalBytes += chunk.length;
      if (totalBytes > maxBytes) {
        callback(
          new Error(`Archive from ${url} exceeds ${maxBytes} bytes limit.`),
        );
        return;
      }
      callback(null, chunk);
    },
  });
  const writeStream = fs.createWriteStream(destPath);
  if (typeof onStreamCreated === "function") {
    onStreamCreated(writeStream);
  }
  try {
    await pipeline(Readable.fromWeb(res.body), byteLimiter, writeStream);
  } catch (err) {
    await res.body?.cancel().catch(() => {});
    await closeWriteStream(writeStream);
    throw err;
  }
}

function runCommand(command, args, { env } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      stdio: ["ignore", "ignore", "pipe"],
      windowsHide: true,
      ...(env ? { env: { ...process.env, ...env } } : {}),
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

function runCommandCapture(command, args, { env } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
      ...(env ? { env: { ...process.env, ...env } } : {}),
    });
    const stdoutChunks = [];
    const stderrChunks = [];
    child.stdout.on("data", (chunk) => stdoutChunks.push(chunk));
    child.stderr.on("data", (chunk) => stderrChunks.push(chunk));
    child.on("error", reject);
    child.on("close", (code) => {
      const stdout = Buffer.concat(stdoutChunks).toString("utf8");
      const stderr = Buffer.concat(stderrChunks).toString("utf8");
      if (code === 0) {
        resolve(stdout);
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

const CONTROL_CHAR_NO_CR_RE = /[\x00-\x0c\x0e-\x1f\x7f]/;

export function validateTarListing(tvzfOutput, tzfOutput) {
  if (typeof tvzfOutput !== "string" || typeof tzfOutput !== "string") {
    throw new Error("Invalid tar listing output.");
  }
  for (const rawLine of tvzfOutput.split(/\r?\n/)) {
    if (!rawLine.trim()) {
      continue;
    }
    const entryType = rawLine[0];
    if (entryType !== "-" && entryType !== "d") {
      throw new Error(
        `Archive contains forbidden non-regular/non-directory entry: "${rawLine.trim()}"`,
      );
    }
  }
  for (const rawLine of tzfOutput.split(/\n/)) {
    if (CONTROL_CHAR_NO_CR_RE.test(rawLine)) {
      throw new Error(`Archive contains control characters in entry path.`);
    }
    const entry = rawLine.replace(/\r$/, "");
    if (entry.includes("\r")) {
      throw new Error(`Archive contains control characters in entry path.`);
    }
    if (!entry) {
      continue;
    }
    if (
      entry.startsWith("/") ||
      /^[A-Za-z]:/.test(entry) ||
      entry.includes("\\") ||
      /(^|\/)\.\.(\/|$)/.test(entry)
    ) {
      throw new Error(`Archive contains unsafe path entry: "${entry}"`);
    }
  }
}

let cachedTarExtractFlags = null;

function detectTarExtractFlags() {
  if (cachedTarExtractFlags !== null) {
    return cachedTarExtractFlags;
  }
  try {
    const child = spawnSync("tar", ["--help"], {
      encoding: "utf8",
      timeout: 3000,
      windowsHide: true,
    });
    const helpText = `${child?.stdout ?? ""}\n${child?.stderr ?? ""}`;
    cachedTarExtractFlags =
      helpText.includes("--no-same-owner") &&
      helpText.includes("--no-same-permissions")
        ? ["--no-same-owner", "--no-same-permissions"]
        : [];
  } catch {
    cachedTarExtractFlags = [];
  }
  return cachedTarExtractFlags;
}

function escapePsSingleQuoted(value) {
  // PowerShell treats ASCII ' and Unicode curly single quotes (U+2018, U+2019,
  // U+201A, U+201B) as single-quoted string delimiters. Double all 5.
  return String(value).replace(/['\u2018\u2019\u201A\u201B]/g, "$&$&");
}

function resolveWindowsPowerShell() {
  return path.join(
    process.env.SystemRoot || "C:\\Windows",
    "System32",
    "WindowsPowerShell",
    "v1.0",
    "powershell.exe",
  );
}

export function buildZipInspectionScript(archivePath) {
  const openReadArg =
    archivePath === undefined
      ? "$env:AGY_LAZY_ZIP_PATH"
      : `'${escapePsSingleQuoted(archivePath)}'`;
  return [
    "$ErrorActionPreference = 'Stop'",
    "Add-Type -AssemblyName System.IO.Compression.FileSystem",
    `$zip = [System.IO.Compression.ZipFile]::OpenRead(${openReadArg})`,
    "try {",
    "  foreach ($entry in $zip.Entries) {",
    "    $name = $entry.FullName",
    "    if ($name -match '[\\x00-\\x1f\\x7f-\\x9f]') { throw \"Archive contains control characters in zip entry: $name\" }",
    "    if ($name -match '^[\\\\/]' -or $name -match '^[A-Za-z]:' -or $name -match ':') { throw \"Archive contains unsafe rooted/drive/ADS zip entry: $name\" }",
    "    $norm = $name -replace '\\\\', '/'",
    "    if ($norm -match '(^|/)\\.\\.(/|$)') { throw \"Archive contains path traversal zip entry: $name\" }",
    "    $unixMode = ($entry.ExternalAttributes -shr 16) -band 0xF000",
    "    if ($unixMode -eq 0xA000) { throw \"Archive contains symlink zip entry: $name\" }",
    "    if (($entry.ExternalAttributes -band 0x400) -ne 0) { throw \"Archive contains reparse point zip entry: $name\" }",
    "  }",
    "} finally {",
    "  $zip.Dispose()",
    "}",
  ].join("; ");
}

async function inspectZipArchive(archivePath, runCommandFn = runCommand) {
  await runCommandFn(
    resolveWindowsPowerShell(),
    ["-NoProfile", "-NonInteractive", "-Command", buildZipInspectionScript()],
    { env: { AGY_LAZY_ZIP_PATH: archivePath } },
  );
}

export async function extractArchive(
  archivePath,
  outDir,
  targetInfo,
  { runCommandFn = runCommand, rmFn = fsp.rm, mkdirFn = fsp.mkdir } = {},
) {
  if (targetInfo.archiveExt === ".tar.gz") {
    const tvzf = await runCommandCapture("tar", ["-tvzf", archivePath], {
      env: { LC_ALL: "C" },
    });
    const tzf = await runCommandCapture("tar", ["-tzf", archivePath], {
      env: { LC_ALL: "C" },
    });
    validateTarListing(tvzf, tzf);
    const flags = detectTarExtractFlags();
    await runCommandFn("tar", [...flags, "-xzf", archivePath, "-C", outDir]);
    return;
  }

  if (targetInfo.isWindows) {
    await inspectZipArchive(archivePath, runCommandFn);
    const winTar = path.join(
      process.env.SystemRoot || "C:\\Windows",
      "System32",
      "tar.exe",
    );
    try {
      await runCommandFn(winTar, ["-xf", archivePath, "-C", outDir]);
      return;
    } catch {
      await rmFn(outDir, { recursive: true, force: true });
      await mkdirFn(outDir, { recursive: true });
      await runCommandFn(
        resolveWindowsPowerShell(),
        [
          "-NoProfile",
          "-NonInteractive",
          "-Command",
          "$ErrorActionPreference='Stop'; Add-Type -AssemblyName System.IO.Compression.FileSystem; [System.IO.Compression.ZipFile]::ExtractToDirectory($env:AGY_LAZY_ZIP_PATH, $env:AGY_LAZY_EXTRACT_DIR)",
        ],
        {
          env: {
            AGY_LAZY_ZIP_PATH: archivePath,
            AGY_LAZY_EXTRACT_DIR: outDir,
          },
        },
      );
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
  const sidecarPath = `${binaryPath}.sha256`;
  const existingTargetStat = await fsp.lstat(binaryPath).catch(() => null);
  const targetExists = existingTargetStat !== null;

  let sidecarPrewritten = false;
  const restoreSidecar = async () => {
    if (!sidecarPrewritten) {
      return;
    }
    if (fs.existsSync(binaryPath)) {
      return;
    }
    const sidecarStat = await fsp.lstat(sidecarPath).catch(() => null);
    if (!isTrustedRegularStat(sidecarStat, platform)) {
      return;
    }
    const existingSidecar = parseSha256Sidecar(
      await fsp.readFile(sidecarPath, "utf8").catch(() => ""),
    );
    if (!existingSidecar || !digestsEqual(existingSidecar, stagedDigest)) {
      return;
    }
    await fsp.rm(sidecarPath, { force: true }).catch(() => {});
  };

  if (!targetExists) {
    // Fresh install: write/rename the .sha256 sidecar before moving the binary
    // into place so concurrent readers never observe an un-sidecar'd binary.
    await writeSha256Sidecar(binaryPath, stagedDigest, { platform });
    sidecarPrewritten = true;
  }

  try {
    await renameFn(stagedBinary, binaryPath);
    if (targetExists) {
      await writeSha256Sidecar(binaryPath, stagedDigest, { platform });
    }
    return binaryPath;
  } catch (err) {
    const code = err && typeof err === "object" ? err.code : undefined;
    if (!LOCK_ERROR_CODES.has(code)) {
      await restoreSidecar();
      throw err;
    }

    const existingStat = await fsp.lstat(binaryPath).catch(() => null);
    if (!isTrustedRegularStat(existingStat, platform)) {
      await restoreSidecar();
      throw err;
    }

    const existingDigest = await sha256File(binaryPath);
    if (!digestsEqual(stagedDigest, existingDigest)) {
      await restoreSidecar();
      throw err;
    }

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
      downloadController.abort(
        new Error(`Download timed out after ${DOWNLOAD_TIMEOUT_MS}ms`),
      );
    }, DOWNLOAD_TIMEOUT_MS);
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
    const extractedParent = path.dirname(extractedBinary);
    const extractedParentStat = await fsp.lstat(extractedParent).catch(() => null);
    if (
      !extractedParentStat ||
      extractedParentStat.isSymbolicLink() ||
      !extractedParentStat.isDirectory()
    ) {
      throw new Error(
        `Archive "${asset.archiveName}" extracted parent directory "${asset.extractDirName}" is missing or untrusted (symlink/non-directory).`,
      );
    }
    const extractedStat = await fsp.lstat(extractedBinary).catch(() => null);
    if (
      !extractedStat ||
      extractedStat.isSymbolicLink() ||
      !extractedStat.isFile()
    ) {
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
        if (child.exitCode === null && child.signalCode === null) {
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
