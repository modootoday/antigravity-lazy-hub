import os from "node:os";
import path from "node:path";

export const RELEASE_REPO = "modootoday/antigravity-lazy-hub";
export const RELEASE_BASE_URL = `https://github.com/${RELEASE_REPO}/releases/download`;

const SEMVER_RE = /^\d+\.\d+\.\d+(-rc\.\d+)?$/;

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

export function assertValidVersion(version) {
  if (typeof version !== "string" || !SEMVER_RE.test(version)) {
    throw new Error(
      `Invalid agy-lazy version "${String(version)}". Expected X.Y.Z or X.Y.Z-rc.N.`,
    );
  }
  return version;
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
