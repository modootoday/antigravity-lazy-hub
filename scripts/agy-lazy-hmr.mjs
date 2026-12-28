import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { StringDecoder } from "node:string_decoder";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SEMVER_RE = /^\d+\.\d+\.\d+(-rc\.\d+)?$/;
const CRASH_WINDOW_MS = 60_000;
const CRASH_MAX_RESPAWNS = 5;
const DEFAULT_PLUGIN_MANIFEST_CANDIDATES = [
  path.resolve(__dirname, "..", ".antigravity-plugin", "plugin.json"),
  path.resolve(__dirname, "..", "plugin.json"),
];

function findOnPathStandalone({
  env = process.env,
  platform = process.platform,
} = {}) {
  const rawPath =
    platform === "win32" ? (env.PATH || env.Path || "") : (env.PATH ?? "");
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

function parseWorkspaceArg(args = [], fallbackCwd = process.cwd()) {
  if (Array.isArray(args)) {
    for (let i = 0; i < args.length; i += 1) {
      const arg = args[i];
      if (arg === "--workspace" && i + 1 < args.length) {
        const value = args[i + 1];
        if (typeof value === "string" && value.trim()) {
          return path.resolve(value.trim());
        }
      } else if (typeof arg === "string" && arg.startsWith("--workspace=")) {
        const value = arg.slice("--workspace=".length).trim();
        if (value) {
          return path.resolve(value);
        }
      }
    }
  }
  return path.resolve(fallbackCwd);
}

export function defaultInventoryPaths({
  args = [],
  cwd = process.cwd(),
  env = process.env,
  homedir = os.homedir(),
} = {}) {
  const workspaceDir = parseWorkspaceArg(args, cwd);
  const home = homedir || env.HOME || env.USERPROFILE || os.homedir();
  const candidates = [
    path.join(
      home,
      ".gemini",
      "config",
      ".agy-lazy",
      "snapshots",
      "inventory.json",
    ),
    path.join(
      workspaceDir,
      ".agents",
      ".agy-lazy",
      "snapshots",
      "inventory.json",
    ),
  ];
  return [...new Set(candidates)];
}

async function statFileInfo(filePath) {
  if (!filePath) {
    return null;
  }
  try {
    const stat = await fsp.stat(filePath);
    if (!stat.isFile()) {
      return { path: filePath, state: "missing" };
    }
    return {
      path: filePath,
      mtimeMs: stat.mtimeMs,
      size: stat.size,
    };
  } catch {
    return { path: filePath, state: "missing" };
  }
}

function statStamp(info) {
  if (!info || info.state === "missing" || info.state === "none") {
    return null;
  }
  return `${info.mtimeMs}:${info.size}`;
}

async function readManifestVersionSafe(
  manifestCandidates,
  previousVersion = null,
) {
  for (const candidate of manifestCandidates) {
    try {
      const text = await fsp.readFile(candidate, "utf8");
      const parsed = JSON.parse(text);
      if (
        parsed &&
        typeof parsed.version === "string" &&
        SEMVER_RE.test(parsed.version)
      ) {
        return parsed.version;
      }
    } catch {
      // Tolerate transient ENOENT / partial write / parse error during plugin install.
    }
  }
  return previousVersion ?? null;
}

export async function collectWatchFingerprint({
  binaryPath,
  hmrModulePath = null,
  manifestCandidates = DEFAULT_PLUGIN_MANIFEST_CANDIDATES,
  inventoryPaths = [],
  env = process.env,
  platform = process.platform,
  previousVersion = null,
  findOnPathFn = findOnPathStandalone,
} = {}) {
  const version = await readManifestVersionSafe(
    manifestCandidates,
    previousVersion,
  );
  const binary = binaryPath
    ? await statFileInfo(binaryPath)
    : { path: null, state: "missing" };

  const pathBin = findOnPathFn({ env, platform });
  const pathBinary = pathBin
    ? await statFileInfo(pathBin)
    : { path: null, state: "none" };

  const targets = Array.isArray(inventoryPaths) ? inventoryPaths : [];
  const inventory = await Promise.all(
    targets.map((invPath) => statFileInfo(invPath)),
  );

  const hmrModule = hmrModulePath
    ? await statFileInfo(hmrModulePath)
    : { path: null, state: "none" };

  return JSON.stringify({
    version,
    binary,
    pathBinary,
    inventory,
    hmrModule,
  });
}

function workerFingerprintKey(fingerprintJson) {
  const parsed = parseJsonObjectSafe(fingerprintJson);
  if (!parsed) {
    return fingerprintJson;
  }
  return JSON.stringify({
    version: parsed.version,
    binary: parsed.binary,
    pathBinary: parsed.pathBinary,
    inventory: parsed.inventory,
  });
}

const TOOLS_LIST_CHANGED_NOTIFICATION = JSON.stringify({
  jsonrpc: "2.0",
  method: "notifications/tools/list_changed",
});
const TOOLS_LIST_PROBE_ID = "__agy_lazy_hmr_probe_tools_list__";
const TOOLS_LIST_PROBE_FRAME = JSON.stringify({
  jsonrpc: "2.0",
  id: TOOLS_LIST_PROBE_ID,
  method: "tools/list",
  params: {},
});
const WORKER_CHANGE_REASONS = new Set([
  "plugin-version",
  "binary",
  "path-binary",
  "inventory",
]);

function canonicalizeJson(value) {
  if (Array.isArray(value)) {
    return value.map(canonicalizeJson);
  }
  if (value && typeof value === "object") {
    const out = {};
    for (const key of Object.keys(value).sort()) {
      if (value[key] !== undefined) {
        out[key] = canonicalizeJson(value[key]);
      }
    }
    return out;
  }
  return value;
}

export function computeToolsListDigest(result) {
  if (!result || typeof result !== "object") {
    return null;
  }
  const canonical = JSON.stringify(canonicalizeJson(result));
  return crypto.createHash("sha256").update(canonical, "utf8").digest("hex");
}

function probeToolsListDigest(child, timeoutMs = 250) {
  return new Promise((resolve) => {
    if (
      !child ||
      !child.stdin ||
      !child.stdout ||
      child.exitCode !== null ||
      child.signalCode !== null
    ) {
      resolve(null);
      return;
    }

    let settled = false;
    let timer = null;
    let onData = null;

    const finish = (digest) => {
      if (settled) {
        return;
      }
      settled = true;
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      if (onData && child.stdout) {
        if (typeof child.stdout.pause === "function") {
          child.stdout.pause();
        }
        child.stdout.removeListener("data", onData);
        onData = null;
      }
      if (typeof child.removeListener === "function") {
        child.removeListener("exit", onEnd);
        child.removeListener("error", onEnd);
      }
      resolve(digest);
    };

    const onEnd = () => finish(null);

    const splitter = createNdjsonSplitter((line) => {
      if (settled) {
        return;
      }
      const msg = parseJsonObjectSafe(line);
      if (!msg || msg.id !== TOOLS_LIST_PROBE_ID || typeof msg.method === "string") {
        return;
      }
      if (Object.hasOwn(msg, "error") && msg.error != null) {
        finish(null);
        return;
      }
      finish(computeToolsListDigest(msg.result));
    }, () => {});

    onData = (chunk) => splitter.push(chunk);
    child.stdout.on("data", onData);
    if (typeof child.stdout.resume === "function") {
      child.stdout.resume();
    }
    if (typeof child.once === "function") {
      child.once("exit", onEnd);
      child.once("error", onEnd);
    }
    timer = setTimeout(() => finish(null), timeoutMs);
    if (typeof timer.unref === "function") {
      timer.unref();
    }
    if (!writeLineSafe(child.stdin, TOOLS_LIST_PROBE_FRAME)) {
      finish(null);
    }
  });
}

function shouldEmitToolsListChanged(reason) {
  if (typeof reason !== "string" || !reason) {
    return false;
  }
  return reason.split(",").some((part) => WORKER_CHANGE_REASONS.has(part));
}

function describeWorkerChange(prevFp, nextFp) {
  try {
    const prev = JSON.parse(prevFp);
    const next = JSON.parse(nextFp);
    const reasons = [];
    if (prev.version !== next.version) {
      reasons.push("plugin-version");
    }
    if (JSON.stringify(prev.binary) !== JSON.stringify(next.binary)) {
      reasons.push("binary");
    }
    if (JSON.stringify(prev.pathBinary) !== JSON.stringify(next.pathBinary)) {
      reasons.push("path-binary");
    }
    if (JSON.stringify(prev.inventory) !== JSON.stringify(next.inventory)) {
      reasons.push("inventory");
    }
    return reasons.length > 0 ? reasons.join(",") : "watch-change";
  } catch {
    return "watch-change";
  }
}

function parseJsonObjectSafe(line) {
  try {
    const parsed = JSON.parse(line);
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? parsed
      : null;
  } catch {
    return null;
  }
}

const MAX_NDJSON_LINE_BYTES = 16 * 1024 * 1024;

function createNdjsonSplitter(onLine, onOverflow = null) {
  const decoder = new StringDecoder("utf8");
  let remainder = "";
  let discardingOversizeLine = false;

  const reportOverflow = (len) => {
    const msg = `[agy-lazy] NDJSON line exceeded ${MAX_NDJSON_LINE_BYTES} bytes (${len}); discarding oversized line`;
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

  const emitLines = () => {
    let newlineIdx = remainder.indexOf("\n");
    while (newlineIdx !== -1) {
      let line = remainder.slice(0, newlineIdx);
      remainder = remainder.slice(newlineIdx + 1);
      if (line.endsWith("\r")) {
        line = line.slice(0, -1);
      }
      const lineBytes = Buffer.byteLength(line, "utf8");
      if (lineBytes > MAX_NDJSON_LINE_BYTES) {
        reportOverflow(lineBytes);
      } else if (line.trim().length > 0) {
        onLine(line);
      }
      newlineIdx = remainder.indexOf("\n");
    }
  };

  return {
    setHandler(nextHandler) {
      onLine = nextHandler;
    },
    push(chunk) {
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
        discardingOversizeLine = false;
        emitLines();
      } else {
        remainder += text;
        emitLines();
      }
      const remBytes = Buffer.byteLength(remainder, "utf8");
      if (remBytes > MAX_NDJSON_LINE_BYTES) {
        reportOverflow(remBytes);
        remainder = "";
        discardingOversizeLine = true;
      }
    },
    flush() {
      const tail = decoder.end();
      if (discardingOversizeLine) {
        const nlIdx = tail.indexOf("\n");
        if (nlIdx === -1) {
          remainder = "";
          return;
        }
        remainder = tail.slice(nlIdx + 1);
        discardingOversizeLine = false;
      } else {
        remainder += tail;
      }
      emitLines();
      const remBytes = Buffer.byteLength(remainder, "utf8");
      if (remBytes > MAX_NDJSON_LINE_BYTES) {
        reportOverflow(remBytes);
        remainder = "";
        return;
      }
      if (remainder.length > 0) {
        let line = remainder;
        remainder = "";
        if (line.endsWith("\r")) {
          line = line.slice(0, -1);
        }
        if (line.trim().length > 0) {
          onLine(line);
        }
      }
    },
  };
}

function writeLineSafe(stream, line) {
  if (!stream || stream.destroyed || stream.writableEnded) {
    return false;
  }
  try {
    stream.write(`${line}\n`);
    return true;
  } catch {
    return false;
  }
}

export function stopChildGracefully(
  child,
  graceMs = 500,
  platform = process.platform,
) {
  const effectivePlatform =
    typeof platform === "string"
      ? platform
      : (platform?.platform ?? process.platform);
  return new Promise((resolve) => {
    if (!child || child.exitCode !== null || child.signalCode !== null) {
      resolve();
      return;
    }

    let settled = false;
    let fallbackTimer = null;
    let killerTimer = null;
    const finish = () => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(graceTimer);
      if (fallbackTimer) {
        clearTimeout(fallbackTimer);
      }
      if (killerTimer) {
        clearTimeout(killerTimer);
      }
      child.removeListener("exit", finish);
      child.removeListener("close", finish);
      resolve();
    };

    child.once("exit", finish);
    child.once("close", finish);

    try {
      if (child.stdin && !child.stdin.destroyed && child.stdin.writable) {
        child.stdin.end();
      }
    } catch {
      // Ignore EPIPE when child already closed stdin.
    }

    const forceKillChild = () => {
      if (child.exitCode !== null || child.signalCode !== null) {
        return;
      }
      const trySigkill = () => {
        try {
          if (child.exitCode === null && child.signalCode === null) {
            child.kill("SIGKILL");
          }
        } catch {
          // Ignore already-exited errors.
        }
      };
      if (effectivePlatform === "win32" && child.pid) {
        try {
          const killer = spawn(
            "taskkill",
            ["/PID", String(child.pid), "/T", "/F"],
            { stdio: "ignore", windowsHide: true },
          );
          killerTimer = setTimeout(() => {
            try {
              killer.kill();
            } catch {
              // Ignore already-exited killer errors.
            }
            trySigkill();
          }, 1500);
          if (typeof killerTimer.unref === "function") {
            killerTimer.unref();
          }
          killer.once("error", () => {
            if (killerTimer) {
              clearTimeout(killerTimer);
              killerTimer = null;
            }
            trySigkill();
          });
          killer.once("exit", (code) => {
            if (killerTimer) {
              clearTimeout(killerTimer);
              killerTimer = null;
            }
            if (code !== 0) {
              trySigkill();
            }
          });
          return;
        } catch {
          trySigkill();
          return;
        }
      }
      trySigkill();
    };

    const graceTimer = setTimeout(() => {
      if (child.exitCode === null && child.signalCode === null) {
        forceKillChild();
      }
      fallbackTimer = setTimeout(() => {
        if (child.exitCode === null && child.signalCode === null) {
          try {
            child.kill("SIGKILL");
          } catch {
            // Ignore already-exited errors.
          }
        }
        finish();
      }, 1500);
      if (typeof fallbackTimer.unref === "function") {
        fallbackTimer.unref();
      }
    }, graceMs);
    if (typeof graceTimer.unref === "function") {
      graceTimer.unref();
    }
  });
}

export async function runHmrSession({
  args = [],
  hmrModulePath = null,
  resolveBinary,
  spawnChild = (bin, spawnArgs) =>
    spawn(bin, spawnArgs, {
      stdio: ["pipe", "pipe", "inherit"],
      windowsHide: true,
    }),
  lineBus,
  stdout = process.stdout,
  stderr = process.stderr,
  pollIntervalMs = 2000,
  drainTimeoutMs = 15_000,
  handshakeTimeoutMs = 10_000,
  toolsListProbeTimeoutMs = 250,
  inventoryPaths = defaultInventoryPaths({ args }),
  manifestCandidates = DEFAULT_PLUGIN_MANIFEST_CANDIDATES,
  env = process.env,
  platform = process.platform,
  state = {},
  isShuttingDown = () => false,
  onShutdownRegister = () => {},
  helpers = {},
} = {}) {
  const findOnPathFn =
    typeof helpers.findOnPath === "function"
      ? helpers.findOnPath
      : findOnPathStandalone;

  const logStderr = (message) => {
    try {
      if (stderr && !stderr.destroyed && !stderr.writableEnded) {
        stderr.write(`${message}\n`);
      }
    } catch {
      // Ignore stderr write errors during teardown.
    }
  };

  let activeBinaryPath = state.activeBinaryPath ?? null;
  let activeState = null;
  let candidateChild = null;
  let cachedInitializeFrame = state.cachedInitializeFrame ?? null;
  let cachedInitializeId = state.cachedInitializeId;
  let cachedInitializedFrame = state.cachedInitializedFrame ?? null;
  let currentFingerprint = state.currentFingerprint ?? null;
  let lastKnownVersion = state.lastKnownVersion ?? null;
  let lastToolsListDigest = state.lastToolsListDigest ?? null;
  let crashTimestamps = Array.isArray(state.crashTimestamps)
    ? [...state.crashTimestamps]
    : [];
  const pendingQueue = Array.isArray(state.pendingQueue)
    ? [...state.pendingQueue]
    : [];
  const loadedHmrStamp = state.loadedHmrStamp ?? null;
  const failedHmrStamp = state.failedHmrStamp ?? null;

  let swapping = false;
  let draining = false;
  let reloadingHmr = false;
  let polling = false;
  let shuttingDown = false;
  let sessionEnded = false;
  let pollTimer = null;
  let unsubscribeLineBus = null;
  const MAX_SUPPRESSED_FAILED_IDS = 4096;
  const suppressedFailedIds = new Set(
    Array.isArray(state.suppressedFailedIds)
      ? state.suppressedFailedIds.slice(-MAX_SUPPRESSED_FAILED_IDS)
      : [],
  );
  const inFlightIds = new Map();
  const toolsListRequestIds = new Set();
  const drainWaiters = [];

  const rememberSuppressedFailedId = (key) => {
    if (suppressedFailedIds.has(key)) {
      suppressedFailedIds.delete(key);
    }
    suppressedFailedIds.add(key);
    while (suppressedFailedIds.size > MAX_SUPPRESSED_FAILED_IDS) {
      const oldest = suppressedFailedIds.values().next().value;
      suppressedFailedIds.delete(oldest);
    }
  };

  let resolveDone;
  const donePromise = new Promise((resolve) => {
    resolveDone = resolve;
  });

  const exportHandoffState = () => ({
    activeChild:
      activeState && !activeState.retired ? activeState.child : null,
    activeStdoutSplitter:
      activeState && !activeState.retired ? activeState.splitter : null,
    activeBinaryPath,
    cachedInitializeFrame,
    cachedInitializeId,
    cachedInitializedFrame,
    pendingQueue: [...pendingQueue],
    suppressedFailedIds: [...suppressedFailedIds],
    currentFingerprint,
    lastKnownVersion,
    lastToolsListDigest,
    crashTimestamps: [...crashTimestamps],
    loadedHmrStamp,
    failedHmrStamp,
  });

  const updateLastKnownVersion = (fingerprint) => {
    const parsed = parseJsonObjectSafe(fingerprint);
    if (parsed && typeof parsed.version === "string") {
      lastKnownVersion = parsed.version;
    }
  };

  const notifyDrainWaiters = () => {
    while (drainWaiters.length > 0) {
      const waiter = drainWaiters.shift();
      waiter();
    }
  };

  const waitForDrain = (timeoutMs) => {
    if (inFlightIds.size === 0 || shuttingDown || sessionEnded) {
      return Promise.resolve(true);
    }
    return new Promise((resolve) => {
      let settled = false;
      const finish = (drained) => {
        if (settled) {
          return;
        }
        settled = true;
        clearTimeout(timer);
        const idx = drainWaiters.indexOf(onDrain);
        if (idx !== -1) {
          drainWaiters.splice(idx, 1);
        }
        resolve(drained);
      };
      const onDrain = () => finish(inFlightIds.size === 0);
      drainWaiters.push(onDrain);
      const timer = setTimeout(() => finish(inFlightIds.size === 0), timeoutMs);
      if (typeof timer.unref === "function") {
        timer.unref();
      }
    });
  };

  const trackOutgoingRequest = (line) => {
    const msg = parseJsonObjectSafe(line);
    if (
      msg &&
      msg.id !== undefined &&
      msg.id !== null &&
      typeof msg.method === "string"
    ) {
      const key = JSON.stringify(msg.id);
      suppressedFailedIds.delete(key);
      inFlightIds.set(key, msg.id);
      if (msg.method === "tools/list") {
        toolsListRequestIds.add(key);
        while (toolsListRequestIds.size > 1024) {
          const oldest = toolsListRequestIds.values().next().value;
          toolsListRequestIds.delete(oldest);
        }
      }
    }
  };

  const failInFlightRequests = (reason) => {
    if (inFlightIds.size === 0) {
      return;
    }
    for (const [key, origId] of inFlightIds.entries()) {
      rememberSuppressedFailedId(key);
      writeLineSafe(
        stdout,
        JSON.stringify({
          jsonrpc: "2.0",
          id: origId,
          error: {
            code: -32000,
            message: reason,
          },
        }),
      );
    }
    inFlightIds.clear();
    notifyDrainWaiters();
  };

  const emitCrashErrorsForInFlight = () => {
    failInFlightRequests("MCP worker exited unexpectedly; respawning");
  };

  const forwardStdoutLine = (workerState, line) => {
    if (workerState.retired || sessionEnded) {
      return;
    }
    const msg = parseJsonObjectSafe(line);
    if (
      msg &&
      msg.id !== undefined &&
      msg.id !== null &&
      !msg.method
    ) {
      if (msg.id === TOOLS_LIST_PROBE_ID) {
        return;
      }
      const key = JSON.stringify(msg.id);
      if (toolsListRequestIds.delete(key) && msg.result && typeof msg.result === "object") {
        const digest = computeToolsListDigest(msg.result);
        if (digest !== null) {
          lastToolsListDigest = digest;
        }
      }
      if (suppressedFailedIds.has(key)) {
        suppressedFailedIds.delete(key);
        return;
      }
      inFlightIds.delete(key);
      if (inFlightIds.size === 0) {
        notifyDrainWaiters();
      }
    }
    writeLineSafe(stdout, line);
  };

  const detachChildStdout = (workerState) => {
    if (!workerState) {
      return;
    }
    if (
      workerState.child &&
      workerState.child.stdout &&
      workerState.stdoutDataHandler
    ) {
      if (typeof workerState.child.stdout.pause === "function") {
        workerState.child.stdout.pause();
      }
      workerState.child.stdout.removeListener(
        "data",
        workerState.stdoutDataHandler,
      );
      workerState.stdoutDataHandler = null;
    }
  };

  const attachActiveStdout = (workerState, existingSplitter = null) => {
    detachChildStdout(workerState);
    if (!workerState.child || !workerState.child.stdout) {
      return;
    }
    const splitter =
      existingSplitter ??
      createNdjsonSplitter(
        (line) => forwardStdoutLine(workerState, line),
        logStderr,
      );
    splitter.setHandler((line) => forwardStdoutLine(workerState, line));
    const onData = (chunk) => splitter.push(chunk);
    workerState.stdoutDataHandler = onData;
    workerState.splitter = splitter;
    workerState.child.stdout.on("data", onData);
    if (typeof workerState.child.stdout.resume === "function") {
      workerState.child.stdout.resume();
    }
  };

  const detachLifecycleHandlers = (workerState) => {
    if (
      !workerState ||
      !workerState.child ||
      typeof workerState.child.removeListener !== "function"
    ) {
      return;
    }
    if (workerState.exitHandler) {
      workerState.child.removeListener("exit", workerState.exitHandler);
    }
    if (workerState.errorHandler) {
      workerState.child.removeListener("error", workerState.errorHandler);
    }
  };

  const createWorkerState = (child) => {
    const workerState = {
      child,
      retired: false,
      exitHandled: false,
      stdoutDataHandler: null,
      splitter: null,
      exitHandler: null,
      errorHandler: null,
    };
    const onExit = (code, signal) => {
      if (workerState.exitHandled) {
        return;
      }
      workerState.exitHandled = true;
      if (
        (swapping || reloadingHmr) &&
        !shuttingDown &&
        !sessionEnded &&
        workerState === activeState
      ) {
        workerState.retired = true;
        failInFlightRequests("worker exited during reload");
        return;
      }
      if (
        workerState.retired ||
        shuttingDown ||
        sessionEnded ||
        swapping ||
        reloadingHmr
      ) {
        return;
      }
      void handleUnexpectedExit(workerState, code, signal);
    };
    const onError = (err) => {
      if (workerState.exitHandled) {
        return;
      }
      workerState.exitHandled = true;
      if (
        (swapping || reloadingHmr) &&
        !shuttingDown &&
        !sessionEnded &&
        workerState === activeState
      ) {
        workerState.retired = true;
        failInFlightRequests("worker errored during reload");
        return;
      }
      if (
        workerState.retired ||
        shuttingDown ||
        sessionEnded ||
        swapping ||
        reloadingHmr
      ) {
        return;
      }
      logStderr(
        `[agy-lazy] MCP worker error: ${err instanceof Error ? err.message : String(err)}`,
      );
      void handleUnexpectedExit(workerState, null, null);
    };
    workerState.exitHandler = onExit;
    workerState.errorHandler = onError;
    if (child && typeof child.once === "function") {
      child.once("exit", onExit);
      child.once("error", onError);
    }
    if (child && (child.exitCode !== null || child.signalCode !== null)) {
      queueMicrotask(() => onExit(child.exitCode, child.signalCode));
    }
    return workerState;
  };

  const flushPendingQueue = (workerState) => {
    while (
      pendingQueue.length > 0 &&
      !draining &&
      !swapping &&
      !reloadingHmr &&
      !shuttingDown &&
      !sessionEnded
    ) {
      if (!workerState || !workerState.child || workerState.retired) {
        break;
      }
      const line = pendingQueue.shift();
      const msg = parseJsonObjectSafe(line);
      if (msg && msg.method === "initialize") {
        if (msg.id !== undefined && msg.id !== null) {
          cachedInitializeFrame = line;
          cachedInitializeId = msg.id;
        }
      } else if (msg && msg.method === "notifications/initialized") {
        cachedInitializedFrame = line;
      }
      trackOutgoingRequest(line);
      writeLineSafe(workerState.child.stdin, line);
    }
  };

  const replayHandshake = (child) => {
    return new Promise((resolve, reject) => {
      const bufferedLines = [];
      let settled = false;
      let probingTools = false;
      let timer = null;
      let probeTimer = null;
      let stdoutDataHandler = null;
      let splitter = null;

      const cleanup = () => {
        if (timer) {
          clearTimeout(timer);
          timer = null;
        }
        if (probeTimer) {
          clearTimeout(probeTimer);
          probeTimer = null;
        }
        if (child && child.stdout && stdoutDataHandler) {
          if (typeof child.stdout.pause === "function") {
            child.stdout.pause();
          }
          child.stdout.removeListener("data", stdoutDataHandler);
          stdoutDataHandler = null;
        }
        if (child && typeof child.removeListener === "function") {
          child.removeListener("error", onError);
          child.removeListener("exit", onExit);
        }
      };

      const fail = (err) => {
        if (settled) {
          return;
        }
        settled = true;
        cleanup();
        reject(err);
      };

      const succeed = (toolsListDigest = null) => {
        if (settled) {
          return;
        }
        settled = true;
        cleanup();
        resolve({ splitter, bufferedLines, toolsListDigest });
      };

      const onError = (err) => {
        fail(err instanceof Error ? err : new Error(String(err)));
      };

      const onExit = (code, signal) => {
        fail(
          new Error(
            probingTools
              ? `candidate worker exited during tools/list probe (code=${code ?? "null"}, signal=${signal ?? "null"})`
              : `candidate worker exited during handshake (code=${code ?? "null"}, signal=${signal ?? "null"})`,
          ),
        );
      };

      if (!child) {
        fail(new Error("spawnChild returned null/undefined"));
        return;
      }

      if (typeof child.once === "function") {
        child.once("error", onError);
        child.once("exit", onExit);
      }

      if (!cachedInitializeFrame) {
        const quickTimer = setTimeout(() => {
          if (child.exitCode !== null || child.signalCode !== null) {
            fail(
              new Error(
                `candidate worker exited prematurely (code=${child.exitCode ?? "null"})`,
              ),
            );
            return;
          }
          succeed(null);
        }, 20);
        if (typeof quickTimer.unref === "function") {
          quickTimer.unref();
        }
        timer = quickTimer;
        return;
      }

      const expectedInitKey = JSON.stringify(cachedInitializeId);

      splitter = createNdjsonSplitter((line) => {
        if (settled) {
          bufferedLines.push(line);
          return;
        }
        const msg = parseJsonObjectSafe(line);
        if (!msg) {
          fail(
            new Error(
              probingTools
                ? "invalid JSON received during tools/list probe"
                : "invalid JSON received during initialize handshake",
            ),
          );
          return;
        }
        if (
          probingTools &&
          msg.id === TOOLS_LIST_PROBE_ID &&
          typeof msg.method !== "string"
        ) {
          if (Object.hasOwn(msg, "error") && msg.error != null) {
            succeed(null);
            return;
          }
          succeed(computeToolsListDigest(msg.result));
          return;
        }
        if (
          !probingTools &&
          msg.id !== undefined &&
          msg.id !== null &&
          JSON.stringify(msg.id) === expectedInitKey &&
          typeof msg.method !== "string"
        ) {
          if (Object.hasOwn(msg, "error") && msg.error != null) {
            const errMsg =
              typeof msg.error?.message === "string"
                ? msg.error.message
                : JSON.stringify(msg.error);
            fail(new Error(`initialize handshake error: ${errMsg}`));
            return;
          }
          if (cachedInitializedFrame) {
            writeLineSafe(child.stdin, cachedInitializedFrame);
          }
          // Swallow the synthetic initialize response and probe tools/list for SHA-256 digest gating.
          if (timer) {
            clearTimeout(timer);
            timer = null;
          }
          probingTools = true;
          probeTimer = setTimeout(() => succeed(null), toolsListProbeTimeoutMs);
          if (typeof probeTimer.unref === "function") {
            probeTimer.unref();
          }
          if (!writeLineSafe(child.stdin, TOOLS_LIST_PROBE_FRAME)) {
            fail(
              new Error(
                "failed to write tools/list probe frame to candidate worker",
              ),
            );
          }
          return;
        }
        bufferedLines.push(line);
      }, logStderr);

      if (child.stdout) {
        stdoutDataHandler = (chunk) => splitter.push(chunk);
        child.stdout.on("data", stdoutDataHandler);
      }

      timer = setTimeout(() => {
        fail(
          new Error(
            `initialize handshake timed out after ${handshakeTimeoutMs}ms`,
          ),
        );
      }, handshakeTimeoutMs);
      if (typeof timer.unref === "function") {
        timer.unref();
      }

      if (!writeLineSafe(child.stdin, cachedInitializeFrame)) {
        fail(
          new Error("failed to write cached initialize frame to candidate worker"),
        );
      }
    });
  };

  const cleanupSessionResources = () => {
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
    if (unsubscribeLineBus) {
      unsubscribeLineBus();
      unsubscribeLineBus = null;
    }
    onShutdownRegister(null);
  };

  const finishForHmrReload = async (targetStamp) => {
    if (shuttingDown || sessionEnded || reloadingHmr) {
      return;
    }
    reloadingHmr = true;
    draining = true;

    const drained = await waitForDrain(drainTimeoutMs);
    if (shuttingDown || sessionEnded) {
      return;
    }
    if (!drained && inFlightIds.size > 0) {
      failInFlightRequests("HMR layer reload drain timed out");
    }

    // Stop polling and detach from lineBus + active worker WITHOUT killing activeChild.
    cleanupSessionResources();
    if (activeState) {
      detachChildStdout(activeState);
      detachLifecycleHandlers(activeState);
    }

    sessionEnded = true;
    resolveDone({
      action: "reload_hmr",
      targetStamp,
      state: exportHandoffState(),
    });
  };

  async function shutdown(exitCode = 0) {
    if (shuttingDown || sessionEnded) {
      return donePromise;
    }
    shuttingDown = true;
    cleanupSessionResources();
    notifyDrainWaiters();

    const stops = [];
    if (candidateChild) {
      stops.push(stopChildGracefully(candidateChild, 500, platform));
      candidateChild = null;
    }
    if (activeState && activeState.child) {
      activeState.retired = true;
      detachChildStdout(activeState);
      detachLifecycleHandlers(activeState);
      stops.push(stopChildGracefully(activeState.child, 500, platform));
    }
    await Promise.all(stops);
    sessionEnded = true;
    resolveDone({ action: "exit", code: exitCode });
    return { action: "exit", code: exitCode };
  }

  async function performHotSwap(reason) {
    if (swapping || reloadingHmr || shuttingDown || sessionEnded) {
      return;
    }
    swapping = true;
    draining = true;
    const oldState = activeState;

    let newChild = null;
    try {
      const drained = await waitForDrain(drainTimeoutMs);
      if (shuttingDown || sessionEnded || reloadingHmr) {
        return;
      }
      if (!drained && inFlightIds.size > 0) {
        failInFlightRequests("MCP worker hot-swap drain timed out");
      }

      let newBinaryPath;
      try {
        newBinaryPath = await resolveBinary();
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        logStderr(`[agy-lazy] HMR rollback (${reason}): ${msg}`);
        return;
      }

      try {
        newChild = spawnChild(newBinaryPath, args);
        candidateChild = newChild;
        if (
          newChild &&
          newChild.stdin &&
          typeof newChild.stdin.on === "function"
        ) {
          newChild.stdin.on("error", () => {});
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        logStderr(`[agy-lazy] HMR rollback (${reason}): spawn failed: ${msg}`);
        return;
      }

      let handshakeResult;
      try {
        handshakeResult = await replayHandshake(newChild);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        logStderr(`[agy-lazy] HMR rollback (${reason}): ${msg}`);
        await stopChildGracefully(newChild, 500, platform);
        candidateChild = null;
        return;
      }

      if (shuttingDown || sessionEnded || reloadingHmr) {
        await stopChildGracefully(newChild, 500, platform);
        candidateChild = null;
        return;
      }

      if (oldState) {
        oldState.retired = true;
        detachChildStdout(oldState);
        detachLifecycleHandlers(oldState);
      }

      const nextDigest = handshakeResult.toolsListDigest ?? null;
      let prevDigest = lastToolsListDigest;
      if (
        prevDigest === null &&
        nextDigest !== null &&
        oldState &&
        oldState.child &&
        Boolean(cachedInitializedFrame || cachedInitializeFrame)
      ) {
        prevDigest = await probeToolsListDigest(
          oldState.child,
          toolsListProbeTimeoutMs,
        );
      }
      if (nextDigest !== null) {
        lastToolsListDigest = nextDigest;
      }
      const listChangedByDigest =
        prevDigest !== null && nextDigest !== null
          ? prevDigest !== nextDigest
          : shouldEmitToolsListChanged(reason);

      const newState = createWorkerState(newChild);
      candidateChild = null;
      activeState = newState;
      activeBinaryPath = newBinaryPath;
      for (const line of handshakeResult.bufferedLines) {
        forwardStdoutLine(newState, line);
      }
      attachActiveStdout(newState, handshakeResult.splitter);

      if (oldState && oldState.child) {
        await stopChildGracefully(oldState.child, 500, platform);
      }

      currentFingerprint = await collectWatchFingerprint({
        binaryPath: newBinaryPath,
        hmrModulePath,
        manifestCandidates,
        inventoryPaths,
        env,
        platform,
        previousVersion: lastKnownVersion,
        findOnPathFn,
      });
      updateLastKnownVersion(currentFingerprint);

      if (
        !shuttingDown &&
        !sessionEnded &&
        !reloadingHmr &&
        !newState.retired &&
        !newState.exitHandled &&
        Boolean(cachedInitializedFrame || cachedInitializeFrame) &&
        listChangedByDigest
      ) {
        writeLineSafe(stdout, TOOLS_LIST_CHANGED_NOTIFICATION);
      }

      if (!newState.retired && !newState.exitHandled) {
        logStderr(
          `[agy-lazy] hot-swapped MCP worker (${reason}) -> ${newBinaryPath}`,
        );
      } else {
        logStderr(
          `[agy-lazy] MCP worker exited during hot-swap handoff; scheduling respawn`,
        );
      }
    } finally {
      candidateChild = null;
      draining = false;
      swapping = false;
      if (!shuttingDown && !sessionEnded && !reloadingHmr) {
        if (
          activeState &&
          (activeState.retired || activeState.exitHandled)
        ) {
          void handleUnexpectedExit(activeState, null, null);
        } else {
          flushPendingQueue(activeState);
        }
      }
    }
  }

  async function handleUnexpectedExit(deadState, code, signal) {
    if (shuttingDown || sessionEnded || swapping || reloadingHmr) {
      return;
    }
    deadState.retired = true;
    detachChildStdout(deadState);
    detachLifecycleHandlers(deadState);
    emitCrashErrorsForInFlight();

    const now = Date.now();
    crashTimestamps = crashTimestamps.filter(
      (ts) => now - ts <= CRASH_WINDOW_MS,
    );
    crashTimestamps.push(now);
    if (crashTimestamps.length > CRASH_MAX_RESPAWNS) {
      logStderr(
        `[agy-lazy] MCP worker crashed ${crashTimestamps.length} times within ${CRASH_WINDOW_MS / 1000}s; giving up.`,
      );
      await shutdown(1);
      return;
    }

    swapping = true;
    draining = true;
    logStderr(
      `[agy-lazy] MCP worker exited unexpectedly (code=${code ?? "null"}, signal=${signal ?? "null"}); respawning (${crashTimestamps.length}/${CRASH_MAX_RESPAWNS})...`,
    );

    let newChild = null;
    try {
      const newBinaryPath = await resolveBinary();
      newChild = spawnChild(newBinaryPath, args);
      candidateChild = newChild;
      if (
        newChild &&
        newChild.stdin &&
        typeof newChild.stdin.on === "function"
      ) {
        newChild.stdin.on("error", () => {});
      }
      const handshakeResult = await replayHandshake(newChild);
      if (shuttingDown || sessionEnded || reloadingHmr) {
        await stopChildGracefully(newChild, 500, platform);
        candidateChild = null;
        return;
      }

      if (handshakeResult.toolsListDigest !== null) {
        lastToolsListDigest = handshakeResult.toolsListDigest;
      }
      const newState = createWorkerState(newChild);
      candidateChild = null;
      activeState = newState;
      activeBinaryPath = newBinaryPath;
      for (const line of handshakeResult.bufferedLines) {
        forwardStdoutLine(newState, line);
      }
      attachActiveStdout(newState, handshakeResult.splitter);
      currentFingerprint = await collectWatchFingerprint({
        binaryPath: newBinaryPath,
        hmrModulePath,
        manifestCandidates,
        inventoryPaths,
        env,
        platform,
        previousVersion: lastKnownVersion,
        findOnPathFn,
      });
      updateLastKnownVersion(currentFingerprint);
    } catch (err) {
      if (newChild) {
        await stopChildGracefully(newChild, 500, platform);
      }
      candidateChild = null;
      const msg = err instanceof Error ? err.message : String(err);
      logStderr(`[agy-lazy] MCP worker respawn failed: ${msg}`);
      swapping = false;
      draining = false;
      await shutdown(1);
      return;
    } finally {
      candidateChild = null;
      draining = false;
      swapping = false;
      if (!shuttingDown && !sessionEnded && !reloadingHmr) {
        if (
          activeState &&
          (activeState.retired || activeState.exitHandled)
        ) {
          void handleUnexpectedExit(activeState, null, null);
        } else {
          flushPendingQueue(activeState);
        }
      }
    }
  }

  const pollTick = async () => {
    if (polling || swapping || reloadingHmr || shuttingDown || sessionEnded) {
      return;
    }
    polling = true;
    try {
      const nextFingerprint = await collectWatchFingerprint({
        binaryPath: activeBinaryPath,
        hmrModulePath,
        manifestCandidates,
        inventoryPaths,
        env,
        platform,
        previousVersion: lastKnownVersion,
        findOnPathFn,
      });
      if (shuttingDown || sessionEnded || swapping || reloadingHmr) {
        return;
      }

      // Layer 2 self-reload check takes priority over worker swap.
      if (hmrModulePath) {
        const parsedNext = parseJsonObjectSafe(nextFingerprint);
        const hmrStamp = statStamp(parsedNext?.hmrModule);
        if (
          hmrStamp &&
          hmrStamp !== loadedHmrStamp &&
          hmrStamp !== failedHmrStamp
        ) {
          await finishForHmrReload(hmrStamp);
          return;
        }
      }

      const prevWorkerKey = workerFingerprintKey(currentFingerprint);
      const nextWorkerKey = workerFingerprintKey(nextFingerprint);
      if (nextWorkerKey !== prevWorkerKey) {
        const reason = describeWorkerChange(currentFingerprint, nextFingerprint);
        await performHotSwap(reason);
      }
    } catch {
      // Transient stat/read errors during external upgrades are tolerated.
    } finally {
      polling = false;
    }
  };

  const handleIncomingLine = (line) => {
    if (shuttingDown || sessionEnded) {
      return;
    }
    const msg = parseJsonObjectSafe(line);
    if (msg && msg.method === "initialize") {
      if (!draining && msg.id !== undefined && msg.id !== null) {
        cachedInitializeFrame = line;
        cachedInitializeId = msg.id;
      }
    } else if (msg && msg.method === "notifications/initialized") {
      if (!draining) {
        cachedInitializedFrame = line;
      }
    }

    if (
      draining ||
      swapping ||
      reloadingHmr ||
      !activeState ||
      activeState.retired
    ) {
      pendingQueue.push(line);
      return;
    }

    trackOutgoingRequest(line);
    writeLineSafe(activeState.child.stdin, line);
  };

  onShutdownRegister((code = 0) => shutdown(code));

  // Re-adopt an existing live worker across HMR-layer reloads, or spawn initial worker.
  if (
    state.activeChild &&
    state.activeChild.exitCode === null &&
    state.activeChild.signalCode === null
  ) {
    activeState = createWorkerState(state.activeChild);
    attachActiveStdout(activeState, state.activeStdoutSplitter ?? null);
    if (!currentFingerprint) {
      currentFingerprint = await collectWatchFingerprint({
        binaryPath: activeBinaryPath,
        hmrModulePath,
        manifestCandidates,
        inventoryPaths,
        env,
        platform,
        previousVersion: lastKnownVersion,
        findOnPathFn,
      });
      updateLastKnownVersion(currentFingerprint);
    }
  } else {
    activeBinaryPath = await resolveBinary();
    const initialChild = spawnChild(activeBinaryPath, args);
    if (
      initialChild &&
      initialChild.stdin &&
      typeof initialChild.stdin.on === "function"
    ) {
      initialChild.stdin.on("error", () => {});
    }
    activeState = createWorkerState(initialChild);
    attachActiveStdout(activeState);

    currentFingerprint = await collectWatchFingerprint({
      binaryPath: activeBinaryPath,
      hmrModulePath,
      manifestCandidates,
      inventoryPaths,
      env,
      platform,
      previousVersion: lastKnownVersion,
      findOnPathFn,
    });
    updateLastKnownVersion(currentFingerprint);
  }

  // Flush frames queued prior to detach before subscribing so FIFO order holds across reload.
  flushPendingQueue(activeState);

  // Subscribe to Layer 1's persistent line bus (drains any lines buffered during reload).
  if (lineBus) {
    unsubscribeLineBus = lineBus.subscribe({
      onLine: handleIncomingLine,
      onEnd: () => {
        void shutdown(0);
      },
    });
  }

  if (isShuttingDown()) {
    await shutdown(0);
    return donePromise;
  }

  if (pollIntervalMs > 0 && !shuttingDown && !sessionEnded) {
    pollTimer = setInterval(() => {
      void pollTick();
    }, pollIntervalMs);
    if (typeof pollTimer.unref === "function") {
      pollTimer.unref();
    }
  }

  return donePromise;
}
