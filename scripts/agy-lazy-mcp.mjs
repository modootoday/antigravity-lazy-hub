#!/usr/bin/env node
import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { Readable, Transform } from "node:stream";
import { pipeline } from "node:stream/promises";
import { StringDecoder } from "node:string_decoder";
import { fileURLToPath, pathToFileURL } from "node:url";

export const RELEASE_REPO = "modootoday/antigravity-lazy-hub";
export const RELEASE_BASE_URL = `https://github.com/${RELEASE_REPO}/releases/download`;

const SEMVER_RE = /^\d+\.\d+\.\d+(-rc\.\d+)?$/;
const CHECKSUM_LINE_RE = /^([a-fA-F0-9]{64})\s+\*?(\S+)$/;

export const SUPPORTED_TARGETS = Object.freeze({
  "linux:x64:musl": Object.freeze({
    target: "x86_64-unknown-linux-musl",
    archiveExt: ".tar.gz",
    binaryName: "agy-lazy",
    isWindows: false,
  }),
  "linux:x64:gnu": Object.freeze({
    target: "x86_64-unknown-linux-gnu",
    archiveExt: ".tar.gz",
    binaryName: "agy-lazy",
    isWindows: false,
  }),
  "linux:arm64:gnu": Object.freeze({
    target: "aarch64-unknown-linux-gnu",
    archiveExt: ".tar.gz",
    binaryName: "agy-lazy",
    isWindows: false,
  }),
  "linux:arm64:musl": Object.freeze({
    target: "aarch64-unknown-linux-musl",
    archiveExt: ".tar.gz",
    binaryName: "agy-lazy",
    isWindows: false,
  }),
  "darwin:arm64": Object.freeze({
    target: "aarch64-apple-darwin",
    archiveExt: ".tar.gz",
    binaryName: "agy-lazy",
    isWindows: false,
  }),
  "darwin:x64": Object.freeze({
    target: "x86_64-apple-darwin",
    archiveExt: ".tar.gz",
    binaryName: "agy-lazy",
    isWindows: false,
  }),
  "win32:x64": Object.freeze({
    target: "x86_64-pc-windows-msvc",
    archiveExt: ".zip",
    binaryName: "agy-lazy.exe",
    isWindows: true,
  }),
  "win32:arm64": Object.freeze({
    target: "aarch64-pc-windows-msvc",
    archiveExt: ".zip",
    binaryName: "agy-lazy.exe",
    isWindows: true,
  }),
});

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PLUGIN_ROOT = path.resolve(__dirname, "..");
const LOCK_ERROR_CODES = new Set(["EPERM", "EACCES", "EEXIST", "EBUSY"]);
const PLUGIN_MANIFEST_CANDIDATES = [
  path.resolve(__dirname, "..", ".antigravity-plugin", "plugin.json"),
  path.resolve(__dirname, "..", "plugin.json"),
];

function readPluginVersion(
  previousVersion = null,
  manifestCandidates = PLUGIN_MANIFEST_CANDIDATES,
) {
  for (let attempt = 0; attempt < 3; attempt += 1) {
    for (const candidate of manifestCandidates) {
      try {
        const text = fs.readFileSync(candidate, "utf8");
        const manifest = JSON.parse(text);
        if (
          manifest &&
          typeof manifest.version === "string" &&
          SEMVER_RE.test(manifest.version)
        ) {
          return manifest.version;
        }
      } catch (err) {
        const code = err && typeof err === "object" ? err.code : undefined;
        if (
          err instanceof SyntaxError ||
          code === "ENOENT" ||
          code === "EBUSY" ||
          code === "EPERM" ||
          code === "EACCES"
        ) {
          continue;
        }
        throw err;
      }
    }
    if (attempt < 2) {
      try {
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 25);
      } catch {
        // Ignore if SharedArrayBuffer is unavailable.
      }
    }
  }
  return previousVersion ?? null;
}

export function assertValidVersion(version) {
  if (typeof version !== "string" || !SEMVER_RE.test(version)) {
    throw new Error(
      `Invalid agy-lazy version "${String(version)}". Expected X.Y.Z or X.Y.Z-rc.N.`,
    );
  }
  return version;
}

export function resolveTarget({
  platform = process.platform,
  arch = process.arch,
  libc,
} = {}) {
  if (platform === "linux" && (arch === "x64" || arch === "arm64")) {
    const defaultLibc = arch === "x64" ? "musl" : "gnu";
    const normalizedLibc = (libc ?? defaultLibc).trim().toLowerCase();
    const key = `linux:${arch}:${normalizedLibc}`;
    const info = SUPPORTED_TARGETS[key];
    if (!info) {
      throw new Error(
        `Unsupported Linux ${arch} libc "${libc}". Supported values: musl, gnu.`,
      );
    }
    return info;
  }

  const key = `${platform}:${arch}`;
  const info = SUPPORTED_TARGETS[key];
  if (!info) {
    throw new Error(
      `Unsupported platform/arch "${platform}/${arch}". ` +
        `Set AGY_LAZY_BIN to a locally built agy-lazy executable.`,
    );
  }
  return info;
}

export function resolveReleaseBaseUrl({ baseUrl, env = process.env } = {}) {
  const raw = baseUrl !== undefined ? baseUrl : env?.AGY_LAZY_BASE_URL;
  if (raw === undefined) {
    return RELEASE_BASE_URL;
  }
  const trimmed = String(raw).trim();
  if (!trimmed) {
    throw new Error("AGY_LAZY_BASE_URL is set but empty.");
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid AGY_LAZY_BASE_URL "${trimmed}".`);
  }
  if (parsed.protocol !== "https:") {
    throw new Error(`AGY_LAZY_BASE_URL must use https:// (got "${trimmed}").`);
  }
  if (parsed.username || parsed.password) {
    throw new Error(
      `AGY_LAZY_BASE_URL must not contain credentials (got "${trimmed}").`,
    );
  }
  if (parsed.hash) {
    throw new Error(
      `AGY_LAZY_BASE_URL must not contain fragments (got "${trimmed}").`,
    );
  }
  if (parsed.search) {
    throw new Error(
      `AGY_LAZY_BASE_URL must not contain query parameters (got "${trimmed}").`,
    );
  }
  return parsed.href.replace(/\/+$/, "");
}

export function buildReleaseAsset(version, targetInfo, options = {}) {
  assertValidVersion(version);
  const baseUrl = resolveReleaseBaseUrl(options);
  const tag = `v${version}`;
  const extractDirName = `agy-lazy-${tag}-${targetInfo.target}`;
  const archiveName = `${extractDirName}${targetInfo.archiveExt}`;
  return {
    tag,
    extractDirName,
    archiveName,
    archiveUrl: `${baseUrl}/${tag}/${archiveName}`,
    checksumsUrl: `${baseUrl}/${tag}/SHA256SUMS`,
  };
}

export function getCacheDir({
  env = process.env,
  platform = process.platform,
  homedir = os.homedir(),
} = {}) {
  if (platform === "win32") {
    const base = env.LOCALAPPDATA || path.join(homedir, "AppData", "Local");
    return path.join(base, "agy-lazy", "cache");
  }
  if (platform === "darwin") {
    return path.join(homedir, "Library", "Caches", "agy-lazy");
  }
  const base = env.XDG_CACHE_HOME || path.join(homedir, ".cache");
  return path.join(base, "agy-lazy");
}

export function parseSha256Sums(text) {
  if (typeof text !== "string") {
    throw new Error("SHA256SUMS content must be a string.");
  }

  const map = new Map();
  const lines = text.split(/\r?\n/);

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i].trim();
    if (!line || line.startsWith("#")) {
      continue;
    }

    const match = CHECKSUM_LINE_RE.exec(line);
    if (!match) {
      throw new Error(`Malformed SHA256SUMS entry on line ${i + 1}: "${line}"`);
    }

    const digest = match[1].toLowerCase();
    const filename = match[2];

    if (map.has(filename) && map.get(filename) !== digest) {
      throw new Error(
        `Conflicting SHA256SUMS entries for "${filename}" on line ${i + 1}.`,
      );
    }
    map.set(filename, digest);
  }

  return map;
}

export function sha256Buffer(buffer) {
  return crypto.createHash("sha256").update(buffer).digest("hex");
}

export function sha256File(filePath) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash("sha256");
    const stream = fs.createReadStream(filePath);
    stream.on("data", (chunk) => hash.update(chunk));
    stream.on("error", reject);
    stream.on("end", () => resolve(hash.digest("hex")));
  });
}

function digestsEqual(a, b) {
  const bufA = Buffer.from(a, "hex");
  const bufB = Buffer.from(b, "hex");
  if (bufA.length !== 32 || bufB.length !== 32) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

export async function verifyArchiveChecksum(
  archivePath,
  archiveName,
  checksumsText,
) {
  const sums = parseSha256Sums(checksumsText);
  const expected = sums.get(archiveName);
  if (!expected) {
    throw new Error(
      `SHA256SUMS does not contain an entry for "${archiveName}".`,
    );
  }

  const actual = await sha256File(archivePath);
  if (!digestsEqual(actual, expected)) {
    throw new Error(
      `SHA-256 verification failed for "${archiveName}": expected ${expected}, got ${actual}.`,
    );
  }

  return actual;
}

export function releasePluginRootCwd({
  cwd = process.cwd(),
  pluginRoot = PLUGIN_ROOT,
  fallbackDir = os.homedir(),
  chdir = process.chdir,
  platform = process.platform,
} = {}) {
  const pathMod = platform === "win32" ? path.win32 : path.posix;
  const normalize = (value) => {
    const resolved = pathMod.resolve(value);
    const rootLen = pathMod.parse(resolved).root.length;
    const trimmed =
      resolved.length > rootLen ? resolved.replace(/[\\/]+$/, "") : resolved;
    return platform === "win32" ? trimmed.toLowerCase() : trimmed;
  };

  const normCwd = normalize(cwd);
  const normRoot = normalize(pluginRoot);
  const rootPrefix = normRoot.endsWith(pathMod.sep)
    ? normRoot
    : `${normRoot}${pathMod.sep}`;

  if (normCwd === normRoot || normCwd.startsWith(rootPrefix)) {
    chdir(fallbackDir);
    return true;
  }
  return false;
}

export function binaryMatchesVersion(
  binaryPath,
  expectedVersion,
  { spawnSyncFn = spawnSync } = {},
) {
  const res = spawnSyncFn(binaryPath, ["--version"], {
    encoding: "utf8",
    timeout: 3000,
    windowsHide: true,
  });
  if (res.error || res.status !== 0) {
    return false;
  }
  return (res.stdout ?? "").trim() === `agy-lazy ${expectedVersion}`;
}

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

export function findOnPath({
  env = process.env,
  platform = process.platform,
} = {}) {
  const rawPath =
    platform === "win32" ? (env.PATH ?? env.Path ?? "") : (env.PATH ?? "");
  if (!rawPath) {
    return null;
  }

  const delimiter = platform === "win32" ? ";" : ":";
  const binaryName = platform === "win32" ? "agy-lazy.exe" : "agy-lazy";

  for (const segment of rawPath.split(delimiter)) {
    const dir =
      platform === "win32"
        ? segment.trim().replace(/^"(.*)"$/, "$1")
        : segment.trim();
    if (!dir) {
      continue;
    }

    const candidate = path.join(dir, binaryName);
    try {
      const linkStat = fs.lstatSync(candidate);
      if (!linkStat.isFile() && !linkStat.isSymbolicLink()) {
        continue;
      }
      const targetStat = linkStat.isSymbolicLink()
        ? fs.statSync(candidate)
        : linkStat;
      if (!targetStat.isFile()) {
        continue;
      }
      if (platform !== "win32") {
        if (process.platform !== "win32" && (targetStat.mode & 0o022) !== 0) {
          continue;
        }
        fs.accessSync(candidate, fs.constants.X_OK);
      }
      return candidate;
    } catch {
      continue;
    }
  }

  return null;
}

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

function detectTarExtractFlags(spawnSyncFn = spawnSync) {
  if (spawnSyncFn === spawnSync && cachedTarExtractFlags !== null) {
    return cachedTarExtractFlags;
  }
  let flags = [];
  try {
    const res = spawnSyncFn("tar", ["--help"], {
      encoding: "utf8",
      timeout: 3000,
      windowsHide: true,
    });
    const helpText = `${res?.stdout ?? ""}\n${res?.stderr ?? ""}`;
    if (
      helpText.includes("--no-same-owner") &&
      helpText.includes("--no-same-permissions")
    ) {
      flags = ["--no-same-owner", "--no-same-permissions"];
    }
  } catch {
    flags = [];
  }
  if (spawnSyncFn === spawnSync) {
    cachedTarExtractFlags = flags;
  }
  return flags;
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

export async function ensureBinary({
  env = process.env,
  platform = process.platform,
  arch = process.arch,
  version,
  manifestCandidates = PLUGIN_MANIFEST_CANDIDATES,
  fetchImpl = fetch,
} = {}) {
  if (Object.hasOwn(env, "AGY_LAZY_BIN")) {
    const override = env.AGY_LAZY_BIN?.trim() ?? "";
    if (!override) {
      throw new Error("AGY_LAZY_BIN is set but empty.");
    }
    const linkStat = await fsp.lstat(override).catch(() => null);
    if (!linkStat || (!linkStat.isFile() && !linkStat.isSymbolicLink())) {
      throw new Error(
        `AGY_LAZY_BIN does not exist or is not a file: ${override}`,
      );
    }
    const targetStat = linkStat.isSymbolicLink()
      ? await fsp.stat(override).catch(() => null)
      : linkStat;
    if (!targetStat || !targetStat.isFile()) {
      throw new Error(
        `AGY_LAZY_BIN does not exist or is not a file: ${override}`,
      );
    }
    if (platform !== "win32" && (targetStat.mode & 0o022) !== 0) {
      throw new Error(
        `Refusing group/world-writable AGY_LAZY_BIN on POSIX: ${override}`,
      );
    }
    return override;
  }

  const resolvedVersion =
    version !== undefined
      ? assertValidVersion(version)
      : readPluginVersion(null, manifestCandidates);
  if (!resolvedVersion) {
    throw new Error(
      `Missing or invalid plugin.json manifest (checked ${manifestCandidates.join(", ")}).`,
    );
  }

  const fromPath = findOnPath({ env, platform });
  if (fromPath && binaryMatchesVersion(fromPath, resolvedVersion)) {
    return fromPath;
  }

  const targetInfo = resolveTarget({
    platform,
    arch,
    libc: env.AGY_LAZY_LIBC,
  });
  const asset = buildReleaseAsset(resolvedVersion, targetInfo, { env });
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
      `[agy-lazy] Downloading ${asset.archiveName} (${asset.tag})...\n`,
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

    process.stderr.write(
      `[agy-lazy] Verifying SHA-256 for ${asset.archiveName}...\n`,
    );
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

export function execPassthrough(binaryPath, args) {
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

export const DEFAULT_HMR_MODULE_PATH = path.resolve(
  __dirname,
  "agy-lazy-hmr.mjs",
);

const MAX_LINE_BYTES = 16 * 1024 * 1024;

function createPersistentLineBus(stdin, onOverflow = null) {
  const decoder = new StringDecoder("utf8");
  let remainder = "";
  let remainderBytes = 0;
  let discardingOversizeLine = false;
  const bufferedLines = [];
  let bufferedHead = 0;
  let subscriber = null;
  let ended = false;
  let destroyed = false;

  const reportOverflow = (len) => {
    const msg = `[agy-lazy] stdin NDJSON line exceeded ${MAX_LINE_BYTES} bytes (${len}); discarding oversized line`;
    if (typeof onOverflow === "function") {
      onOverflow(msg);
    } else {
      try {
        process.stderr.write(`${msg}\n`);
      } catch {
        // Ignore stderr write errors.
      }
    }
  };

  const dispatchLine = (line) => {
    if (subscriber && typeof subscriber.onLine === "function") {
      subscriber.onLine(line);
    } else {
      bufferedLines.push(line);
    }
  };

  const emitLines = () => {
    let start = 0;
    let newlineIdx = remainder.indexOf("\n", start);
    if (newlineIdx === -1) {
      return;
    }
    while (newlineIdx !== -1) {
      const rawLine = remainder.slice(start, newlineIdx);
      const rawBytes = Buffer.byteLength(rawLine, "utf8") + 1;
      remainderBytes = Math.max(0, remainderBytes - rawBytes);
      start = newlineIdx + 1;
      const line = rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine;
      const lineBytes = rawLine.endsWith("\r") ? rawBytes - 2 : rawBytes - 1;
      if (lineBytes > MAX_LINE_BYTES) {
        reportOverflow(lineBytes);
      } else if (line.trim().length > 0) {
        dispatchLine(line);
      }
      newlineIdx = remainder.indexOf("\n", start);
    }
    remainder = remainder.slice(start);
    if (remainder.length === 0) {
      remainderBytes = 0;
    }
  };

  const onData = (chunk) => {
    if (chunk === null || chunk === undefined) {
      return;
    }
    const text = typeof chunk === "string" ? chunk : decoder.write(chunk);
    if (discardingOversizeLine) {
      const nlIdx = text.indexOf("\n");
      if (nlIdx === -1) {
        return;
      }
      remainder = text.slice(nlIdx + 1);
      remainderBytes = Buffer.byteLength(remainder, "utf8");
      discardingOversizeLine = false;
      emitLines();
    } else {
      remainder += text;
      remainderBytes += Buffer.byteLength(text, "utf8");
      emitLines();
    }
    if (remainderBytes > MAX_LINE_BYTES) {
      reportOverflow(remainderBytes);
      remainder = "";
      remainderBytes = 0;
      discardingOversizeLine = true;
    }
  };

  const triggerEnd = () => {
    if (ended) {
      return;
    }
    ended = true;
    const tail = decoder.end();
    if (discardingOversizeLine) {
      const nlIdx = tail.indexOf("\n");
      if (nlIdx === -1) {
        remainder = "";
        remainderBytes = 0;
      } else {
        remainder = tail.slice(nlIdx + 1);
        remainderBytes = Buffer.byteLength(remainder, "utf8");
        discardingOversizeLine = false;
      }
    } else if (tail.length > 0) {
      remainder += tail;
      remainderBytes += Buffer.byteLength(tail, "utf8");
    }
    emitLines();
    if (remainderBytes > MAX_LINE_BYTES) {
      reportOverflow(remainderBytes);
      remainder = "";
      remainderBytes = 0;
    } else if (remainder.length > 0) {
      let line = remainder;
      remainder = "";
      remainderBytes = 0;
      if (line.endsWith("\r")) {
        line = line.slice(0, -1);
      }
      if (line.trim().length > 0) {
        dispatchLine(line);
      }
    }
    if (subscriber && typeof subscriber.onEnd === "function") {
      subscriber.onEnd();
    }
  };

  const onError = () => {
    triggerEnd();
  };

  if (stdin) {
    stdin.on("data", onData);
    stdin.on("end", triggerEnd);
    stdin.on("close", triggerEnd);
    stdin.on("error", onError);
  }

  return {
    subscribe(nextSubscriber) {
      subscriber = nextSubscriber;
      while (bufferedHead < bufferedLines.length && subscriber === nextSubscriber) {
        const line = bufferedLines[bufferedHead];
        bufferedHead += 1;
        if (typeof nextSubscriber.onLine === "function") {
          nextSubscriber.onLine(line);
        }
      }
      if (bufferedHead === bufferedLines.length) {
        bufferedLines.length = 0;
        bufferedHead = 0;
      } else if (bufferedHead > 1024 && bufferedHead * 2 >= bufferedLines.length) {
        bufferedLines.splice(0, bufferedHead);
        bufferedHead = 0;
      }
      if (ended && subscriber === nextSubscriber) {
        if (typeof nextSubscriber.onEnd === "function") {
          nextSubscriber.onEnd();
        }
      }
      return () => {
        if (subscriber === nextSubscriber) {
          subscriber = null;
        }
      };
    },
    destroy() {
      if (destroyed) {
        return;
      }
      destroyed = true;
      subscriber = null;
      if (stdin && typeof stdin.removeListener === "function") {
        stdin.removeListener("data", onData);
        stdin.removeListener("end", triggerEnd);
        stdin.removeListener("close", triggerEnd);
        stdin.removeListener("error", onError);
      }
    },
  };
}

export async function loadHmrModule(
  hmrModulePath,
  seq,
  {
    allowedDir = path.join(PLUGIN_ROOT, "scripts"),
    platform = process.platform,
  } = {},
) {
  const resolved = path.resolve(hmrModulePath);
  const stat = await fsp.lstat(resolved);
  if (stat.isSymbolicLink()) {
    throw new Error(`Refusing symlink HMR module: ${resolved}`);
  }
  if (!stat.isFile()) {
    throw new Error(`HMR module is not a file: ${resolved}`);
  }
  if (platform !== "win32" && (stat.mode & 0o022) !== 0) {
    throw new Error(`Refusing group/world-writable HMR module: ${resolved}`);
  }

  const [realModule, realScriptsDir] = await Promise.all([
    fsp.realpath(resolved),
    fsp.realpath(allowedDir),
  ]);
  const pathMod = platform === "win32" ? path.win32 : path.posix;
  const normModule = platform === "win32" ? realModule.toLowerCase() : realModule;
  const normDir =
    platform === "win32" ? realScriptsDir.toLowerCase() : realScriptsDir;
  const dirPrefix = normDir.endsWith(pathMod.sep)
    ? normDir
    : `${normDir}${pathMod.sep}`;
  if (!normModule.startsWith(dirPrefix)) {
    throw new Error(
      `Refusing HMR module outside scripts directory (${realScriptsDir}): ${realModule}`,
    );
  }

  const versionTag = `${stat.mtimeMs}-${seq}`;
  const moduleUrl = `${pathToFileURL(realModule).href}?v=${encodeURIComponent(versionTag)}`;
  const mod = await import(moduleUrl);
  if (!mod || typeof mod.runHmrSession !== "function") {
    throw new Error(
      `HMR module "${resolved}" does not export runHmrSession().`,
    );
  }
  return {
    mod,
    mtimeMs: stat.mtimeMs,
    size: stat.size,
    stamp: `${stat.mtimeMs}:${stat.size}`,
    versionTag,
  };
}

export async function runFixedLoader({
  args = [],
  hmrModulePath = DEFAULT_HMR_MODULE_PATH,
  hmrAllowedDir = path.join(PLUGIN_ROOT, "scripts"),
  resolveBinary,
  spawnChild = (bin, spawnArgs) =>
    spawn(bin, spawnArgs, {
      stdio: ["pipe", "pipe", "inherit"],
      windowsHide: true,
    }),
  stdin = process.stdin,
  stdout = process.stdout,
  stderr = process.stderr,
  pollIntervalMs = 2000,
  drainTimeoutMs = 15_000,
  handshakeTimeoutMs = 10_000,
  toolsListProbeTimeoutMs = 250,
  inventoryPaths,
  manifestCandidates = PLUGIN_MANIFEST_CANDIDATES,
  env = process.env,
  platform = process.platform,
} = {}) {
  const effectiveResolveBinary =
    typeof resolveBinary === "function"
      ? resolveBinary
      : () => ensureBinary({ env, platform, manifestCandidates });
  const logStderr = (message) => {
    try {
      if (stderr && !stderr.destroyed && !stderr.writableEnded) {
        stderr.write(`${message}\n`);
      }
    } catch {
      // Ignore stderr write errors during teardown.
    }
  };

  let seq = 1;
  let loaded = await loadHmrModule(hmrModulePath, seq, {
    allowedDir: hmrAllowedDir,
    platform,
  });
  let currentMod = loaded.mod;
  const lineBus = createPersistentLineBus(stdin, logStderr);

  let shutdownRequested = false;
  let activeShutdownFn = null;
  const trackedChildren = new Set();

  const onStdoutError = () => {
    shutdownRequested = true;
    if (typeof activeShutdownFn === "function") {
      void activeShutdownFn(0);
    }
  };
  const onStderrError = () => {};
  if (stdout && typeof stdout.on === "function") {
    stdout.on("error", onStdoutError);
  }
  if (stderr && typeof stderr.on === "function") {
    stderr.on("error", onStderrError);
  }

  const trackedSpawnChild = (bin, spawnArgs) => {
    const child = spawnChild(bin, spawnArgs);
    if (child && typeof child.once === "function") {
      trackedChildren.add(child);
      const untrack = () => trackedChildren.delete(child);
      child.once("exit", untrack);
      child.once("close", untrack);
    }
    return child;
  };

  const terminateChild = async (child) => {
    if (
      !child ||
      child.exitCode !== null ||
      child.signalCode !== null
    ) {
      return;
    }
    if (typeof currentMod?.stopChildGracefully === "function") {
      await currentMod.stopChildGracefully(child, 500, platform);
    } else {
      try {
        child.kill("SIGKILL");
      } catch {
        // Ignore already-exited errors.
      }
    }
  };

  const signals =
    platform === "win32"
      ? ["SIGINT", "SIGTERM"]
      : ["SIGINT", "SIGTERM", "SIGHUP"];
  const signalHandlers = signals.map((sig) => {
    const handler = () => {
      shutdownRequested = true;
      if (typeof activeShutdownFn === "function") {
        void activeShutdownFn(0);
      }
    };
    process.on(sig, handler);
    return [sig, handler];
  });

  let handoffState = {
    activeChild: null,
    activeBinaryPath: null,
    cachedInitializeFrame: null,
    cachedInitializeId: undefined,
    cachedInitializedFrame: null,
    pendingQueue: [],
    suppressedFailedIds: [],
    toolsListRequestIds: [],
    currentFingerprint: null,
    lastKnownVersion: null,
    lastToolsListDigest: null,
    crashTimestamps: [],
    failedWorkerFingerprint: null,
    swapFailureCount: 0,
    nextSwapRetryAt: 0,
    loadedHmrStamp: loaded.stamp,
    failedHmrStamp: null,
  };

  try {
    while (true) {
      const effectiveInventoryPaths =
        inventoryPaths ??
        (typeof currentMod.defaultInventoryPaths === "function"
          ? currentMod.defaultInventoryPaths({ args, env, platform })
          : []);

      let result;
      try {
        result = await currentMod.runHmrSession({
          args,
          hmrModulePath,
          resolveBinary: effectiveResolveBinary,
          spawnChild: trackedSpawnChild,
          lineBus,
          stdout,
          stderr,
          pollIntervalMs,
          drainTimeoutMs,
          handshakeTimeoutMs,
          toolsListProbeTimeoutMs,
          inventoryPaths: effectiveInventoryPaths,
          manifestCandidates,
          env,
          platform,
          state: handoffState,
          isShuttingDown: () => shutdownRequested,
          onShutdownRegister: (fn) => {
            activeShutdownFn = fn;
          },
          helpers: { findOnPath },
        });
      } catch (err) {
        await terminateChild(handoffState.activeChild);
        handoffState.activeChild = null;
        for (const child of [...trackedChildren]) {
          await terminateChild(child);
        }
        throw err;
      }

      if (!result || result.action !== "reload_hmr") {
        return result?.code ?? 0;
      }

      handoffState = {
        ...handoffState,
        ...(result.state ?? {}),
      };

      if (shutdownRequested) {
        await terminateChild(handoffState.activeChild);
        handoffState.activeChild = null;
        return 0;
      }

      const targetStamp = result.targetStamp ?? null;
      seq += 1;
      try {
        loaded = await loadHmrModule(hmrModulePath, seq, {
          allowedDir: hmrAllowedDir,
          platform,
        });
        if (shutdownRequested) {
          await terminateChild(handoffState.activeChild);
          handoffState.activeChild = null;
          return 0;
        }
        currentMod = loaded.mod;
        handoffState.loadedHmrStamp = loaded.stamp;
        handoffState.failedHmrStamp = null;
        logStderr(
          `[agy-lazy] hot-reloaded HMR layer -> v=${loaded.versionTag}`,
        );
      } catch (err) {
        if (shutdownRequested) {
          await terminateChild(handoffState.activeChild);
          handoffState.activeChild = null;
          return 0;
        }
        const msg = err instanceof Error ? err.message : String(err);
        logStderr(`[agy-lazy] HMR module reload rollback: ${msg}`);
        if (targetStamp) {
          handoffState.failedHmrStamp = targetStamp;
        }
        // Keep the previous HMR module active and resume with handoffState intact.
      }
    }
  } finally {
    await terminateChild(handoffState.activeChild);
    for (const child of [...trackedChildren]) {
      await terminateChild(child);
    }
    for (const [sig, handler] of signalHandlers) {
      process.removeListener(sig, handler);
    }
    if (stdout && typeof stdout.removeListener === "function") {
      stdout.removeListener("error", onStdoutError);
    }
    if (stderr && typeof stderr.removeListener === "function") {
      stderr.removeListener("error", onStderrError);
    }
    lineBus.destroy();
  }
}

if (isMainModule()) {
  process.stdin?.on?.("error", () => {});
  process.stdout?.on?.("error", () => {});
  process.stderr?.on?.("error", () => {});
  try {
    releasePluginRootCwd();
    const cliArgs = process.argv.slice(2);
    if (cliArgs[0] === "serve" && process.env.AGY_LAZY_NO_HMR !== "1") {
      const exitCode = await runFixedLoader({ args: cliArgs });
      process.exitCode = exitCode;
    } else {
      const binaryPath = await ensureBinary();
      const exitCode = await execPassthrough(binaryPath, cliArgs);
      process.exitCode = exitCode;
    }
  } catch (err) {
    process.stderr.write(
      `[agy-lazy] ${err instanceof Error ? err.message : String(err)}\n`,
    );
    process.exitCode = 1;
  }
}
