#!/usr/bin/env node
/**
 * Read-only Antigravity `SessionStart` drift-check hook for `agy-lazy`.
 *
 * Strictly zero-mutation and fail-open: never modifies plugins or configs,
 * never spawns downstream MCP servers, and emits `{}` on any error, timeout,
 * missing binary, or clean (zero-drift) state.
 *
 * Uses ONLY Node.js built-in modules (zero npm dependencies).
 */
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const DEFAULT_TIMEOUT_MS = 3500;
const MAX_DETAIL_CHARS = 200;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const PLUGIN_VERSION_RE = /^\d+\.\d+\.\d+(-rc\.\d+)?$/;
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PLUGIN_MANIFEST_CANDIDATES = [
  path.resolve(__dirname, "..", ".antigravity-plugin", "plugin.json"),
  path.resolve(__dirname, "..", "plugin.json"),
];

export function readInstalledPluginVersion(
  manifestCandidates = PLUGIN_MANIFEST_CANDIDATES,
) {
  for (const candidate of manifestCandidates) {
    try {
      const text = fs.readFileSync(candidate, "utf8");
      const parsed = JSON.parse(text);
      if (
        parsed &&
        typeof parsed.version === "string" &&
        PLUGIN_VERSION_RE.test(parsed.version.trim())
      ) {
        return parsed.version.trim();
      }
    } catch {
      // Fail open on missing or malformed plugin.json.
    }
  }
  return null;
}

function isTrustedRegularFile(filePath, platform = process.platform) {
  const stat = fs.lstatSync(filePath);
  if (stat.isSymbolicLink() || !stat.isFile()) {
    return false;
  }
  if (process.platform !== "win32" && platform !== "win32" && (stat.mode & 0o022) !== 0) {
    return false;
  }
  return true;
}

const HASH_CHUNK_BYTES = 64 * 1024;

function resolveDefaultHomeDir(env = process.env, platform = process.platform) {
  if (platform === "win32") {
    return env.USERPROFILE || env.HOME || os.homedir();
  }
  return env.HOME || env.USERPROFILE || os.homedir();
}

export function sha256FileSync(filePath) {
  const hash = crypto.createHash("sha256");
  const buf = Buffer.allocUnsafe(HASH_CHUNK_BYTES);
  const fd = fs.openSync(filePath, "r");
  try {
    while (true) {
      const bytesRead = fs.readSync(fd, buf, 0, HASH_CHUNK_BYTES, null);
      if (bytesRead <= 0) {
        break;
      }
      hash.update(
        bytesRead === HASH_CHUNK_BYTES ? buf : buf.subarray(0, bytesRead),
      );
    }
  } finally {
    fs.closeSync(fd);
  }
  return hash.digest();
}

function isTrustedCachedBinary(candidate, platform = process.platform) {
  try {
    if (!isTrustedRegularFile(candidate, platform)) {
      return false;
    }
    if (platform !== "win32") {
      fs.accessSync(candidate, fs.constants.X_OK);
    }

    const sidecarPath = `${candidate}.sha256`;
    if (!isTrustedRegularFile(sidecarPath, platform)) {
      return false;
    }

    const expectedHex = fs.readFileSync(sidecarPath, "utf8").trim();
    if (!SHA256_HEX_RE.test(expectedHex)) {
      return false;
    }

    const actualDigest = sha256FileSync(candidate);
    const expectedDigest = Buffer.from(expectedHex, "hex");
    if (actualDigest.length !== 32 || expectedDigest.length !== 32) {
      return false;
    }
    return crypto.timingSafeEqual(actualDigest, expectedDigest);
  } catch {
    return false;
  }
}

function isExecutableFile(filePath, platform = process.platform) {
  try {
    const linkStat = fs.lstatSync(filePath);
    if (!linkStat.isFile() && !linkStat.isSymbolicLink()) {
      return false;
    }
    const targetStat = linkStat.isSymbolicLink()
      ? fs.statSync(filePath)
      : linkStat;
    if (!targetStat.isFile()) {
      return false;
    }
    if (platform === "win32") {
      return true;
    }
    if (process.platform !== "win32" && platform !== "win32" && (targetStat.mode & 0o022) !== 0) {
      return false;
    }
    fs.accessSync(filePath, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

export function findOnPath(
  binaryName,
  env = process.env,
  platform = process.platform,
  { nativeOnly = false } = {},
) {
  const pathValue =
    platform === "win32" ? (env.PATH ?? env.Path ?? "") : (env.PATH ?? "");
  if (!pathValue) {
    return null;
  }
  const sep = platform === "win32" ? ";" : ":";
  const candidates =
    platform === "win32" && !path.extname(binaryName)
      ? nativeOnly
        ? [`${binaryName}.exe`, binaryName]
        : [`${binaryName}.exe`, `${binaryName}.cmd`, `${binaryName}.bat`, binaryName]
      : [binaryName];

  for (const rawEntry of pathValue.split(sep)) {
    const dir = rawEntry.trim().replace(/^"+|"+$/g, "");
    if (!dir) {
      continue;
    }
    for (const candidate of candidates) {
      const full = path.join(dir, candidate);
      if (isExecutableFile(full, platform)) {
        return full;
      }
    }
  }
  return null;
}

const SEMVER_TAG_RE = /^v?(\d+)\.(\d+)\.(\d+)(?:-rc\.(\d+))?$/;

export function compareVersionTagsDesc(a, b) {
  const ma = SEMVER_TAG_RE.exec(String(a ?? ""));
  const mb = SEMVER_TAG_RE.exec(String(b ?? ""));
  if (!ma && !mb) {
    return String(b ?? "").localeCompare(String(a ?? ""));
  }
  if (!ma) return 1;
  if (!mb) return -1;
  for (let i = 1; i <= 3; i += 1) {
    const diff = Number(mb[i]) - Number(ma[i]);
    if (diff !== 0) return diff;
  }
  const aIsStable = ma[4] === undefined;
  const bIsStable = mb[4] === undefined;
  if (aIsStable !== bIsStable) {
    return aIsStable ? -1 : 1;
  }
  if (aIsStable && bIsStable) {
    return 0;
  }
  return Number(mb[4]) - Number(ma[4]);
}

function getCacheRoot(
  env = process.env,
  platform = process.platform,
  homeDir = resolveDefaultHomeDir(env, platform),
) {
  if (platform === "win32") {
    return path.join(
      env.LOCALAPPDATA || path.join(homeDir, "AppData", "Local"),
      "agy-lazy",
      "cache",
    );
  }
  if (platform === "darwin") {
    return path.join(homeDir, "Library", "Caches", "agy-lazy");
  }
  return path.join(
    env.XDG_CACHE_HOME || path.join(homeDir, ".cache"),
    "agy-lazy",
  );
}

function hostTargetTriples(platform = process.platform, arch = process.arch) {
  if (platform === "win32") {
    if (arch === "x64") return ["x86_64-pc-windows-msvc"];
    if (arch === "arm64") return ["aarch64-pc-windows-msvc"];
    return [];
  }
  if (platform === "darwin") {
    if (arch === "arm64") return ["aarch64-apple-darwin"];
    if (arch === "x64") return ["x86_64-apple-darwin"];
    return [];
  }
  if (platform === "linux") {
    if (arch === "x64") return ["x86_64-unknown-linux-musl", "x86_64-unknown-linux-gnu"];
    if (arch === "arm64") return ["aarch64-unknown-linux-gnu", "aarch64-unknown-linux-musl"];
    return [];
  }
  return [];
}

export function findCachedLauncherBinary(
  env = process.env,
  platform = process.platform,
  homeDir = resolveDefaultHomeDir(env, platform),
  { preferredVersion = null, arch = process.arch } = {},
) {
  const cacheRoot = getCacheRoot(env, platform, homeDir);
  const exeName = platform === "win32" ? "agy-lazy.exe" : "agy-lazy";
  const allowedTargets = new Set(hostTargetTriples(platform, arch));
  if (allowedTargets.size === 0) {
    return null;
  }
  let versionEntries;
  try {
    versionEntries = fs.readdirSync(cacheRoot, { withFileTypes: true });
  } catch {
    return null;
  }
  const rawPreferred =
    typeof preferredVersion === "string" ? preferredVersion.trim() : "";
  const preferredTag = rawPreferred
    ? rawPreferred.startsWith("v")
      ? rawPreferred
      : `v${rawPreferred}`
    : null;
  versionEntries.sort((a, b) => {
    if (preferredTag) {
      const aPref = a.name === preferredTag;
      const bPref = b.name === preferredTag;
      if (aPref !== bPref) {
        return aPref ? -1 : 1;
      }
    }
    return compareVersionTagsDesc(a.name, b.name);
  });
  for (const versionEntry of versionEntries) {
    if (!versionEntry.isDirectory()) {
      continue;
    }
    const versionDir = path.join(cacheRoot, versionEntry.name);
    let targetEntries;
    try {
      targetEntries = fs.readdirSync(versionDir, { withFileTypes: true });
    } catch {
      continue;
    }
    targetEntries.sort((a, b) => a.name.localeCompare(b.name));
    for (const targetEntry of targetEntries) {
      if (!targetEntry.isDirectory() || !allowedTargets.has(targetEntry.name)) {
        continue;
      }
      const candidate = path.join(versionDir, targetEntry.name, exeName);
      if (isTrustedCachedBinary(candidate, platform)) {
        return candidate;
      }
    }
  }
  return null;
}

export function detectVersionSkew(
  binPath,
  pluginVersion,
  {
    env = process.env,
    platform = process.platform,
    homeDir = resolveDefaultHomeDir(env, platform),
  } = {},
) {
  if (!binPath || typeof pluginVersion !== "string" || !pluginVersion.trim()) {
    return null;
  }
  const cleanPluginVer = pluginVersion.trim().replace(/^v/, "");
  if (!PLUGIN_VERSION_RE.test(cleanPluginVer)) {
    return null;
  }
  const expectedTag = `v${cleanPluginVer}`;
  const pathMod = platform === "win32" ? path.win32 : path.posix;
  const normalizeForCompare = (value) => {
    let resolved;
    try {
      resolved = fs.realpathSync(value);
    } catch {
      resolved = pathMod.resolve(value);
    }
    return platform === "win32" ? resolved.toLowerCase() : resolved;
  };
  const cacheRoot = normalizeForCompare(getCacheRoot(env, platform, homeDir));
  const resolvedBin = normalizeForCompare(binPath);
  const rel = pathMod.relative(cacheRoot, resolvedBin);
  if (!rel || rel.startsWith("..") || pathMod.isAbsolute(rel)) {
    return null;
  }
  const parts = rel.split(pathMod.sep);
  if (parts.length !== 3) {
    return null;
  }
  const cachedTag = parts[0];
  if (!SEMVER_TAG_RE.test(cachedTag) || cachedTag === expectedTag) {
    return null;
  }
  return sanitizeDetail(
    `cached binary ${cachedTag} differs from installed plugin ${expectedTag}`,
  );
}

export function resolveBinaryPath(
  env = process.env,
  platform = process.platform,
  homeDir = resolveDefaultHomeDir(env, platform),
  { preferredVersion = null } = {},
) {
  const explicit = (env.AGY_LAZY_BIN || "").trim();
  if (explicit) {
    return isExecutableFile(explicit, platform) ? explicit : null;
  }

  const nativeOnPath = findOnPath("agy-lazy", env, platform, {
    nativeOnly: true,
  });
  if (nativeOnPath) {
    return nativeOnPath;
  }

  const fallback =
    platform === "win32"
      ? path.join(
          env.LOCALAPPDATA || path.join(homeDir, "AppData", "Local"),
          "Programs",
          "agy-lazy",
          "bin",
          "agy-lazy.exe",
        )
      : path.join(homeDir, ".local", "bin", "agy-lazy");
  if (isExecutableFile(fallback, platform)) {
    return fallback;
  }

  const cached = findCachedLauncherBinary(env, platform, homeDir, {
    preferredVersion,
  });
  if (cached) {
    return cached;
  }

  if (platform === "win32") {
    return findOnPath("agy-lazy", env, platform, { nativeOnly: false });
  }

  return null;
}

export function sanitizeDetail(raw) {
  const cleaned = String(raw ?? "")
    .replace(/[\x00-\x1f\x7f-\x9f]/g, " ")
    .replace(/[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g, "")
    .replaceAll("`", "'")
    .replace(/[\[\]]/g, "")
    .replace(/\s+/g, " ")
    .trim();
  if (cleaned.length <= MAX_DETAIL_CHARS) {
    return cleaned;
  }
  return `${cleaned.slice(0, MAX_DETAIL_CHARS - 1)}…`;
}

function summarizeDrift(status) {
  if (typeof status.summary === "string" && status.summary.trim().length > 0) {
    return sanitizeDetail(status.summary);
  }
  const parts = [];
  if (Array.isArray(status.unabsorbed_plugins) && status.unabsorbed_plugins.length > 0) {
    const safePlugins = status.unabsorbed_plugins
      .map((p) => sanitizeDetail(String(p ?? "").replace(/[()]/g, "")))
      .filter(Boolean);
    if (safePlugins.length > 0) {
      parts.push(`plugins: ${safePlugins.join(", ")}`);
    }
  }
  if (Array.isArray(status.new_disable_plugins) && status.new_disable_plugins.length > 0) {
    parts.push(`${status.new_disable_plugins.length} plugin(s) to disable`);
  }
  if (Array.isArray(status.new_vault_skills) && status.new_vault_skills.length > 0) {
    parts.push(`${status.new_vault_skills.length} direct skill(s)`);
  }
  if (Array.isArray(status.new_demote_plugin_rules) && status.new_demote_plugin_rules.length > 0) {
    parts.push(`${status.new_demote_plugin_rules.length} plugin rule(s)`);
  }
  if (Array.isArray(status.new_vault_links) && status.new_vault_links.length > 0) {
    parts.push(`${status.new_vault_links.length} skill link(s)`);
  }
  if (Array.isArray(status.new_proxy_servers) && status.new_proxy_servers.length > 0) {
    parts.push(`${status.new_proxy_servers.length} MCP server(s)`);
  }
  if (
    Array.isArray(status.new_proxy_plugin_mcp_servers) &&
    status.new_proxy_plugin_mcp_servers.length > 0
  ) {
    parts.push(`${status.new_proxy_plugin_mcp_servers.length} plugin MCP server(s)`);
  }
  if (
    Array.isArray(status.new_unindexed_plugin_mcp_servers) &&
    status.new_unindexed_plugin_mcp_servers.length > 0
  ) {
    parts.push(
      `${status.new_unindexed_plugin_mcp_servers.length} unindexed plugin MCP server(s)`,
    );
  }
  const joined = parts.length > 0 ? parts.join(", ") : "pending changes";
  return sanitizeDetail(joined);
}

export function buildSessionStartOutput(status, { skewNote = null } = {}) {
  if (!status || typeof status !== "object" || status.has_drift !== true) {
    return {};
  }
  const detail = summarizeDrift(status);
  const cleanedSkew =
    typeof skewNote === "string" && skewNote.trim().length > 0
      ? sanitizeDetail(skewNote)
      : "";
  const safeSkew = cleanedSkew ? ` Note: ${cleanedSkew}.` : "";
  const userSkew = cleanedSkew ? ` (${cleanedSkew})` : "";
  return {
    injectSteps: [
      {
        systemMessage: {
          systemMessage: `[agy-lazy] Unabsorbed external plugins/skills detected (${detail}).${safeSkew} Do NOT run sync automatically; inform the user only if relevant, and if the user asks to absorb/sync them, run \`agy-lazy sync --scope global --index\`.`,
          metadata: {
            user_markdown: `**[agy-lazy]** 새 외부 플러그인/스킬이 감지되었습니다 (${detail})${userSkew}. 흡수하려면 \`agy-lazy로 흡수해줘\`라고 요청하거나 \`agy-lazy sync --scope global --index\`를 실행하세요.`,
          },
        },
      },
    ],
  };
}

export function runSessionHook({
  env = process.env,
  platform = process.platform,
  homeDir = resolveDefaultHomeDir(env, platform),
  timeoutMs = DEFAULT_TIMEOUT_MS,
  spawnFn = spawnSync,
  manifestCandidates = PLUGIN_MANIFEST_CANDIDATES,
  preferredVersion,
} = {}) {
  const pluginVersion =
    preferredVersion !== undefined
      ? preferredVersion
      : readInstalledPluginVersion(manifestCandidates);
  const binPath = resolveBinaryPath(env, platform, homeDir, {
    preferredVersion: pluginVersion,
  });
  if (!binPath) {
    return {};
  }
  const skewNote = detectVersionSkew(binPath, pluginVersion, {
    env,
    platform,
    homeDir,
  });

  let res;
  try {
    if (platform === "win32" && /\.(cmd|bat)$/i.test(binPath)) {
      if (/["&|<>^%!\r\n\0]/.test(binPath)) {
        return {};
      }
      const comspec = env.ComSpec || "cmd.exe";
      res = spawnFn(
        comspec,
        ["/d", "/s", "/c", `""${binPath}" plugin status --scope global"`],
        {
          encoding: "utf8",
          timeout: timeoutMs,
          windowsHide: true,
          windowsVerbatimArguments: true,
          stdio: ["ignore", "pipe", "ignore"],
        },
      );
    } else {
      res = spawnFn(binPath, ["plugin", "status", "--scope", "global"], {
        encoding: "utf8",
        timeout: timeoutMs,
        windowsHide: true,
        stdio: ["ignore", "pipe", "ignore"],
      });
    }
  } catch {
    return {};
  }

  if (!res || res.error || res.status !== 0 || typeof res.stdout !== "string") {
    return {};
  }

  const raw = res.stdout.trim();
  if (!raw) {
    return {};
  }

  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return {};
  }

  return buildSessionStartOutput(parsed, { skewNote });
}

function canonicalModulePath(p) {
  try {
    const resolved = fs.realpathSync(p);
    return process.platform === "win32" ? resolved.toLowerCase() : resolved;
  } catch {
    const resolved = path.resolve(p);
    return process.platform === "win32" ? resolved.toLowerCase() : resolved;
  }
}

const isMain = (() => {
  if (!process.argv[1]) {
    return false;
  }
  try {
    return (
      canonicalModulePath(process.argv[1]) ===
      canonicalModulePath(fileURLToPath(import.meta.url))
    );
  } catch {
    return false;
  }
})();

if (isMain) {
  process.stdout.on("error", () => {});
  // Drain stdin non-blockingly so Antigravity's hook writer never hits EPIPE,
  // and unref it so an open stdin pipe never keeps the Node.js event loop alive.
  try {
    if (!process.stdin.isTTY) {
      process.stdin.resume();
      process.stdin.on("error", () => {});
      if (typeof process.stdin.unref === "function") {
        process.stdin.unref();
      }
    }
  } catch {
    // Ignore stdin drain errors.
  }

  const payload = runSessionHook();
  process.exitCode = 0;
  process.stdout.write(`${JSON.stringify(payload)}\n`, () => {
    process.exit(0);
  });
}
