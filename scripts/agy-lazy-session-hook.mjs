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
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const DEFAULT_TIMEOUT_MS = 3500;
const MAX_DETAIL_CHARS = 200;

function isExecutableFile(filePath, platform = process.platform) {
  try {
    const stat = fs.statSync(filePath);
    if (!stat.isFile()) {
      return false;
    }
    if (platform === "win32") {
      return true;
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
) {
  const pathValue = env.PATH || env.Path || "";
  if (!pathValue) {
    return null;
  }
  const sep = platform === "win32" ? ";" : ":";
  const candidates =
    platform === "win32" && !path.extname(binaryName)
      ? [`${binaryName}.exe`, `${binaryName}.cmd`, `${binaryName}.bat`, binaryName]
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

function findCachedLauncherBinary(env, platform, homeDir) {
  const cacheRoot =
    platform === "win32"
      ? path.join(
          env.LOCALAPPDATA || path.join(homeDir, "AppData", "Local"),
          "agy-lazy",
          "cache",
        )
      : path.join(env.XDG_CACHE_HOME || path.join(homeDir, ".cache"), "agy-lazy");
  const exeName = platform === "win32" ? "agy-lazy.exe" : "agy-lazy";
  let entries;
  try {
    entries = fs.readdirSync(cacheRoot, { withFileTypes: true });
  } catch {
    return null;
  }
  entries.sort((a, b) => b.name.localeCompare(a.name));
  for (const entry of entries) {
    if (!entry.isDirectory()) {
      continue;
    }
    const candidate = path.join(cacheRoot, entry.name, exeName);
    if (isExecutableFile(candidate, platform)) {
      return candidate;
    }
  }
  return null;
}

export function resolveBinaryPath(
  env = process.env,
  platform = process.platform,
  homeDir = os.homedir(),
) {
  const explicit = (env.AGY_LAZY_BIN || "").trim();
  if (explicit) {
    return isExecutableFile(explicit, platform) ? explicit : null;
  }

  const onPath = findOnPath("agy-lazy", env, platform);
  if (onPath) {
    return onPath;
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

  return findCachedLauncherBinary(env, platform, homeDir);
}

export function sanitizeDetail(raw) {
  const cleaned = String(raw ?? "")
    .replace(/[\x00-\x1f\x7f]/g, " ")
    .replaceAll("`", "'")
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
    parts.push(`plugins: ${status.unabsorbed_plugins.join(", ")}`);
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

export function buildSessionStartOutput(status) {
  if (!status || typeof status !== "object" || status.has_drift !== true) {
    return {};
  }
  const detail = summarizeDrift(status);
  return {
    injectSteps: [
      {
        systemMessage: {
          systemMessage: `[agy-lazy] Unabsorbed external plugins/skills detected (${detail}). Do NOT run sync automatically; inform the user only if relevant, and if the user asks to absorb/sync them, run \`agy-lazy sync --scope global --index\`.`,
          metadata: {
            user_markdown: `**[agy-lazy]** 새 외부 플러그인/스킬이 감지되었습니다 (${detail}). 흡수하려면 \`agy-lazy로 흡수해줘\`라고 요청하거나 \`agy-lazy sync --scope global --index\`를 실행하세요.`,
          },
        },
      },
    ],
  };
}

export function runSessionHook({
  env = process.env,
  platform = process.platform,
  homeDir = os.homedir(),
  timeoutMs = DEFAULT_TIMEOUT_MS,
  spawnFn = spawnSync,
} = {}) {
  const binPath = resolveBinaryPath(env, platform, homeDir);
  if (!binPath) {
    return {};
  }

  let res;
  try {
    res = spawnFn(binPath, ["plugin", "status", "--scope", "global"], {
      encoding: "utf8",
      timeout: timeoutMs,
      windowsHide: true,
      stdio: ["ignore", "pipe", "ignore"],
    });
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

  return buildSessionStartOutput(parsed);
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
