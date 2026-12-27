#!/usr/bin/env node
import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { fileURLToPath } from "node:url";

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
  "linux:arm64": Object.freeze({
    target: "aarch64-unknown-linux-gnu",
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
});

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PLUGIN_ROOT = path.resolve(__dirname, "..");
const LOCK_ERROR_CODES = new Set(["EPERM", "EACCES", "EEXIST", "EBUSY"]);
const PLUGIN_MANIFEST_CANDIDATES = [
  path.resolve(__dirname, "..", ".antigravity-plugin", "plugin.json"),
  path.resolve(__dirname, "..", "plugin.json"),
];

function readPluginVersion() {
  const manifestPath = PLUGIN_MANIFEST_CANDIDATES.find((candidate) =>
    fs.existsSync(candidate),
  );
  if (!manifestPath) {
    throw new Error(
      `Missing plugin.json manifest (checked ${PLUGIN_MANIFEST_CANDIDATES.join(", ")}).`,
    );
  }
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  return assertValidVersion(manifest.version);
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
  if (platform === "linux" && arch === "x64") {
    const normalizedLibc = (libc ?? "musl").trim().toLowerCase();
    const key = `linux:x64:${normalizedLibc}`;
    const info = SUPPORTED_TARGETS[key];
    if (!info) {
      throw new Error(
        `Unsupported Linux x64 libc "${libc}". Supported values: musl, gnu.`,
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

export function buildReleaseAsset(version, targetInfo) {
  assertValidVersion(version);
  const tag = `v${version}`;
  const extractDirName = `agy-lazy-${tag}-${targetInfo.target}`;
  const archiveName = `${extractDirName}${targetInfo.archiveExt}`;
  return {
    tag,
    extractDirName,
    archiveName,
    archiveUrl: `${RELEASE_BASE_URL}/${tag}/${archiveName}`,
    checksumsUrl: `${RELEASE_BASE_URL}/${tag}/SHA256SUMS`,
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
      const stat = fs.statSync(candidate);
      if (!stat.isFile()) {
        continue;
      }
      if (platform !== "win32") {
        fs.accessSync(candidate, fs.constants.X_OK);
      }
      return candidate;
    } catch {
      continue;
    }
  }

  return null;
}

async function downloadText(url) {
  const res = await fetch(url, { redirect: "follow" });
  if (!res.ok) {
    throw new Error(`Failed to fetch ${url}: HTTP ${res.status}`);
  }
  return res.text();
}

async function downloadFile(url, destPath) {
  const res = await fetch(url, { redirect: "follow" });
  if (!res.ok || !res.body) {
    throw new Error(`Failed to download ${url}: HTTP ${res.status}`);
  }
  await pipeline(Readable.fromWeb(res.body), fs.createWriteStream(destPath));
}

function runCommand(command, args) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { stdio: ["ignore", "ignore", "pipe"] });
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

export async function ensureBinary({
  env = process.env,
  platform = process.platform,
  arch = process.arch,
  version = readPluginVersion(),
} = {}) {
  if (Object.hasOwn(env, "AGY_LAZY_BIN")) {
    const override = env.AGY_LAZY_BIN?.trim() ?? "";
    if (!override) {
      throw new Error("AGY_LAZY_BIN is set but empty.");
    }
    const stat = await fsp.stat(override).catch(() => null);
    if (!stat || !stat.isFile()) {
      throw new Error(
        `AGY_LAZY_BIN does not exist or is not a file: ${override}`,
      );
    }
    return override;
  }

  const fromPath = findOnPath({ env, platform });
  if (fromPath && binaryMatchesVersion(fromPath, version)) {
    return fromPath;
  }

  const targetInfo = resolveTarget({
    platform,
    arch,
    libc: env.AGY_LAZY_LIBC,
  });
  const asset = buildReleaseAsset(version, targetInfo);
  const cacheRoot = getCacheDir({ env, platform });
  const installDir = path.join(cacheRoot, asset.tag, targetInfo.target);
  const binaryPath = path.join(installDir, targetInfo.binaryName);

  const cachedStat = await fsp.stat(binaryPath).catch(() => null);
  if (cachedStat && cachedStat.isFile()) {
    return binaryPath;
  }

  await fsp.mkdir(cacheRoot, { recursive: true });
  const tempDir = await fsp.mkdtemp(path.join(cacheRoot, "tmp-"));

  try {
    const archivePath = path.join(tempDir, asset.archiveName);
    const extractDir = path.join(tempDir, "extract");
    await fsp.mkdir(extractDir, { recursive: true });

    process.stderr.write(
      `[agy-lazy] Downloading ${asset.archiveName} (${asset.tag})...\n`,
    );
    const [checksumsText] = await Promise.all([
      downloadText(asset.checksumsUrl),
      downloadFile(asset.archiveUrl, archivePath),
    ]);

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
      `${targetInfo.binaryName}.tmp-${process.pid}`,
    );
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
    releasePluginRootCwd();
    const binaryPath = await ensureBinary();
    const exitCode = await execPassthrough(binaryPath, process.argv.slice(2));
    process.exitCode = exitCode;
  } catch (err) {
    process.stderr.write(
      `[agy-lazy] ${err instanceof Error ? err.message : String(err)}\n`,
    );
    process.exitCode = 1;
  }
}
