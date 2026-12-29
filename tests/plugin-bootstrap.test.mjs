import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import fsp from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  DOWNLOAD_TIMEOUT_MS,
  MAX_ARCHIVE_BYTES,
  MAX_SHA256SUMS_BYTES,
  RELEASE_BASE_URL,
  binaryMatchesVersion,
  buildReleaseAsset,
  buildZipInspectionScript,
  ensureBinary,
  extractArchive,
  fetchHttpsWithManualRedirects,
  findOnPath,
  getCacheDir,
  installStagedBinary,
  isTrustedRegularStat,
  loadHmrModule,
  parseRetryAfterMs,
  parseSha256Sums,
  releasePluginRootCwd,
  resolveReleaseBaseUrl,
  resolveTarget,
  runFixedLoader,
  sha256Buffer,
  validateTarListing,
  verifyArchiveChecksum,
} from "../scripts/agy-lazy-mcp.mjs";
import { fetchHttpsWithManualRedirects as wrapperFetchHttpsWithManualRedirects } from "../wrappers/node/bin/agy-lazy.mjs";
import {
  MAX_BACKPRESSURE_QUEUE_BYTES,
  MAX_NDJSON_LINE_BYTES,
  collectWatchFingerprint,
  defaultInventoryPaths,
  runHmrSession,
  writeLineSafe,
} from "../scripts/agy-lazy-hmr.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");
const pluginRoot = repoRoot;
const launcherPath = path.join(pluginRoot, "scripts", "agy-lazy-mcp.mjs");
const hmrPath = path.join(pluginRoot, "scripts", "agy-lazy-hmr.mjs");

test("plugin.json satisfies schema fields, Cargo.toml version SSOT, and plugin ID policy", () => {
  const cargoToml = fs.readFileSync(path.join(repoRoot, "Cargo.toml"), "utf8");
  const versionMatch = cargoToml.match(
    /\[workspace\.package\][\s\S]*?^version\s*=\s*"([^"]+)"/m,
  );
  assert.ok(versionMatch, "Missing [workspace.package].version in Cargo.toml");
  const workspaceVersion = versionMatch[1];

  const plugin = JSON.parse(
    fs.readFileSync(
      path.join(pluginRoot, ".antigravity-plugin", "plugin.json"),
      "utf8",
    ),
  );
  assert.equal(
    plugin.$schema,
    "https://antigravity.google/schemas/v1/plugin.json",
  );
  assert.equal(plugin.name, "agy-lazy");
  assert.equal(plugin.name.startsWith("antigravity-"), false);
  assert.equal(plugin.displayName, "Antigravity Lazy Hub");
  assert.equal(plugin.version, workspaceVersion);
  assert.equal(plugin.version, "1.1.3");
  assert.equal(
    plugin.description,
    "Hybrid lazy-loading hub for Google Antigravity skills and MCP tools via lazy_find, lazy_inspect, and lazy_call.",
  );
  assert.equal(plugin.logo, "assets/logo.svg");
  assert.ok(plugin.author && typeof plugin.author.name === "string");
  assert.equal(
    plugin.homepage,
    "https://github.com/modootoday/antigravity-lazy-hub",
  );
  assert.equal(plugin.repository?.type, "git");
  assert.equal(
    plugin.repository?.url,
    "https://github.com/modootoday/antigravity-lazy-hub",
  );
  assert.ok(Array.isArray(plugin.suggestedPrompts));
  assert.equal(plugin.suggestedPrompts.length, 3);
  for (const prompt of plugin.suggestedPrompts) {
    assert.equal(typeof prompt, "string");
    assert.ok(prompt.trim().length > 0);
  }
});

test("logo.svg exists, is under 4 KiB, and contains no scripts or external URLs", () => {
  const logoPath = path.join(pluginRoot, "assets", "logo.svg");
  const stat = fs.statSync(logoPath);
  assert.ok(stat.isFile());
  assert.ok(stat.size > 0 && stat.size < 4096, `logo.svg size ${stat.size} bytes`);

  const svg = fs.readFileSync(logoPath, "utf8");
  assert.match(svg, /^<svg\b[^>]*>[\s\S]*<\/svg>\s*$/);
  assert.doesNotMatch(svg, /<script\b/i);
  assert.doesNotMatch(svg, /\bon[a-z]+\s*=/i);

  const withoutSvgNs = svg.replaceAll("http://www.w3.org/2000/svg", "");
  assert.doesNotMatch(withoutSvgNs, /https?:\/\//i);
});

test("mcp_config.json uses node and ${PLUGIN_ROOT}/scripts/agy-lazy-mcp.mjs", () => {
  const mcpConfig = JSON.parse(
    fs.readFileSync(path.join(pluginRoot, "mcp_config.json"), "utf8"),
  );
  assert.deepEqual(mcpConfig, {
    mcpServers: {
      hub: {
        command: "node",
        args: ["${PLUGIN_ROOT}/scripts/agy-lazy-mcp.mjs", "serve"],
      },
    },
  });
});

test("agy-lazy-mcp.mjs and agy-lazy-hmr.mjs import only Node.js built-in modules and use zero fs.watch handles", () => {
  for (const [label, filePath] of [
    ["agy-lazy-mcp.mjs", launcherPath],
    ["agy-lazy-hmr.mjs", hmrPath],
  ]) {
    const source = fs.readFileSync(filePath, "utf8");
    const specifiers = [...source.matchAll(/\bfrom\s+["']([^"']+)["']/g)].map(
      (m) => m[1],
    );
    assert.ok(specifiers.length > 0, `Expected imports in ${label}`);
    for (const spec of specifiers) {
      assert.ok(
        spec.startsWith("node:"),
        `Disallowed non-builtin import "${spec}" in ${label}`,
      );
    }
    assert.equal(
      /\bfs\.watch(File)?\b/.test(source),
      false,
      `${label} must not use fs.watch or fs.watchFile (Windows handle safety)`,
    );
  }
});

test("AGY_LAZY_BIN forwards stdio, argv, and exit code and fails closed when missing or empty", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-plugin-bin-"));
  try {
    let binOverride = process.execPath;
    if (process.platform !== "win32") {
      // GitHub Actions Linux runners may install /usr/local/bin/node with group-write (0o020).
      const shimPath = path.join(tmpDir, "node-shim.sh");
      const escapedExec = process.execPath.replaceAll("'", "'\\''");
      await fsp.writeFile(shimPath, `#!/bin/sh\nexec '${escapedExec}' "$@"\n`, {
        mode: 0o755,
      });
      await fsp.chmod(shimPath, 0o755);
      binOverride = shimPath;
    }

    const childCode = [
      'import fs from "node:fs";',
      'const input = fs.readFileSync(0, "utf8").trim();',
      'const args = process.argv.slice(1);',
      'process.stdout.write(`STDOUT:${input}:${args.join(" ")}\\n`);',
      'process.stderr.write("STDERR:ok\\n");',
      'process.exit(args.includes("--fail") ? 42 : 0);',
    ].join("");

    const ok = spawnSync(
      process.execPath,
      [launcherPath, "--input-type=module", "-e", childCode, "--", "serve", "--check"],
      {
        env: { ...process.env, AGY_LAZY_BIN: binOverride },
        input: "hello\n",
        encoding: "utf8",
      },
    );
    assert.equal(ok.status, 0, ok.stderr);
    assert.equal(ok.stdout, "STDOUT:hello:serve --check\n");
    assert.equal(ok.stderr, "STDERR:ok\n");

    const fail = spawnSync(
      process.execPath,
      [launcherPath, "--input-type=module", "-e", childCode, "--", "--fail"],
      {
        env: { ...process.env, AGY_LAZY_BIN: binOverride },
        input: "boom\n",
        encoding: "utf8",
      },
    );
    assert.equal(fail.status, 42);
    assert.equal(fail.stdout, "STDOUT:boom:--fail\n");
    assert.equal(fail.stderr, "STDERR:ok\n");

    const missing = spawnSync(process.execPath, [launcherPath], {
      env: { ...process.env, AGY_LAZY_BIN: path.join(tmpDir, "missing-bin") },
      encoding: "utf8",
    });
    assert.equal(missing.status, 1);
    assert.equal(missing.stdout, "");
    assert.match(missing.stderr, /does not exist/);

    const empty = spawnSync(process.execPath, [launcherPath], {
      env: { ...process.env, AGY_LAZY_BIN: "   " },
      encoding: "utf8",
    });
    assert.equal(empty.status, 1);
    assert.equal(empty.stdout, "");
    assert.match(empty.stderr, /empty/);

    const dirCase = spawnSync(process.execPath, [launcherPath], {
      env: { ...process.env, AGY_LAZY_BIN: tmpDir },
      encoding: "utf8",
    });
    assert.equal(dirCase.status, 1);
    assert.equal(dirCase.stdout, "");
    assert.match(dirCase.stderr, /not a file/);
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("findOnPath locates platform binary and skips directories or missing entries", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-plugin-path-"));
  try {
    const emptyDir = path.join(tmpDir, "empty");
    const binDir = path.join(tmpDir, "bin");
    await fsp.mkdir(emptyDir, { recursive: true });
    await fsp.mkdir(binDir, { recursive: true });

    const binaryName =
      process.platform === "win32" ? "agy-lazy.exe" : "agy-lazy";
    await fsp.mkdir(path.join(emptyDir, binaryName));

    const fakeBin = path.join(binDir, binaryName);
    await fsp.writeFile(fakeBin, "stub");
    if (process.platform !== "win32") {
      await fsp.chmod(fakeBin, 0o755);
    }

    const delimiter = process.platform === "win32" ? ";" : ":";
    const found = findOnPath({
      env: { PATH: [emptyDir, "", binDir].join(delimiter) },
      platform: process.platform,
    });
    assert.equal(found, fakeBin);

    const notFound = findOnPath({
      env: { PATH: emptyDir },
      platform: process.platform,
    });
    assert.equal(notFound, null);
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("SHA256SUMS parsing and verification accept valid digest and fail closed on tamper or mismatch", async () => {
  const a = "a".repeat(64);
  const b = "B".repeat(64);
  const parsed = parseSha256Sums(
    [
      "# generated checksums",
      "",
      `${a}  agy-lazy-v0.1.2-x86_64-unknown-linux-musl.tar.gz`,
      `${b} *agy-lazy-v0.1.2-x86_64-pc-windows-msvc.zip`,
    ].join("\n"),
  );
  assert.equal(
    parsed.get("agy-lazy-v0.1.2-x86_64-unknown-linux-musl.tar.gz"),
    a,
  );
  assert.equal(
    parsed.get("agy-lazy-v0.1.2-x86_64-pc-windows-msvc.zip"),
    "b".repeat(64),
  );
  assert.throws(
    () => parseSha256Sums("bad-line"),
    /Malformed SHA256SUMS entry/,
  );
  assert.throws(
    () => parseSha256Sums(`${a}  foo.tar.gz\n${"c".repeat(64)}  foo.tar.gz\n`),
    /Conflicting SHA256SUMS entries/,
  );

  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-plugin-sum-"));
  try {
    const archiveName =
      "agy-lazy-v0.1.2-x86_64-unknown-linux-musl.tar.gz";
    const archivePath = path.join(tmpDir, archiveName);
    const payload = Buffer.from("agy-lazy-plugin-archive-payload");
    await fsp.writeFile(archivePath, payload);

    const validDigest = sha256Buffer(payload);
    const validSums = `${validDigest}  ${archiveName}\n`;
    const actual = await verifyArchiveChecksum(
      archivePath,
      archiveName,
      validSums,
    );
    assert.equal(actual, validDigest);

    const tamperedSums = `${"0".repeat(64)}  ${archiveName}\n`;
    await assert.rejects(
      () => verifyArchiveChecksum(archivePath, archiveName, tamperedSums),
      /SHA-256 verification failed/,
    );

    const missingSums = `${validDigest}  other.tar.gz\n`;
    await assert.rejects(
      () => verifyArchiveChecksum(archivePath, archiveName, missingSums),
      /does not contain an entry/,
    );
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("resolveTarget maps all 8 release targets and rejects unsupported platforms", () => {
  const cases = [
    { input: { platform: "linux", arch: "x64" }, target: "x86_64-unknown-linux-musl", ext: ".tar.gz", bin: "agy-lazy" },
    { input: { platform: "linux", arch: "x64", libc: "gnu" }, target: "x86_64-unknown-linux-gnu", ext: ".tar.gz", bin: "agy-lazy" },
    { input: { platform: "linux", arch: "arm64" }, target: "aarch64-unknown-linux-gnu", ext: ".tar.gz", bin: "agy-lazy" },
    { input: { platform: "linux", arch: "arm64", libc: "gnu" }, target: "aarch64-unknown-linux-gnu", ext: ".tar.gz", bin: "agy-lazy" },
    { input: { platform: "linux", arch: "arm64", libc: "musl" }, target: "aarch64-unknown-linux-musl", ext: ".tar.gz", bin: "agy-lazy" },
    { input: { platform: "darwin", arch: "arm64" }, target: "aarch64-apple-darwin", ext: ".tar.gz", bin: "agy-lazy" },
    { input: { platform: "darwin", arch: "x64" }, target: "x86_64-apple-darwin", ext: ".tar.gz", bin: "agy-lazy" },
    { input: { platform: "win32", arch: "x64" }, target: "x86_64-pc-windows-msvc", ext: ".zip", bin: "agy-lazy.exe" },
    { input: { platform: "win32", arch: "arm64" }, target: "aarch64-pc-windows-msvc", ext: ".zip", bin: "agy-lazy.exe" },
  ];

  for (const c of cases) {
    const resolved = resolveTarget(c.input);
    assert.equal(resolved.target, c.target);
    assert.equal(resolved.archiveExt, c.ext);
    assert.equal(resolved.binaryName, c.bin);
  }

  assert.throws(
    () => resolveTarget({ platform: "freebsd", arch: "x64" }),
    /Unsupported platform\/arch/,
  );
  assert.throws(
    () => resolveTarget({ platform: "linux", arch: "x64", libc: "uclibc" }),
    /Unsupported Linux x64 libc/,
  );
  assert.throws(
    () => resolveTarget({ platform: "linux", arch: "arm64", libc: "uclibc" }),
    /Unsupported Linux arm64 libc/,
  );
});

test("buildReleaseAsset and getCacheDir match release workflow naming", () => {
  const win = resolveTarget({ platform: "win32", arch: "x64" });
  const asset = buildReleaseAsset("0.1.2", win);
  assert.equal(asset.tag, "v0.1.2");
  assert.equal(
    asset.archiveUrl,
    `${RELEASE_BASE_URL}/v0.1.2/agy-lazy-v0.1.2-x86_64-pc-windows-msvc.zip`,
  );
  assert.equal(asset.checksumsUrl, `${RELEASE_BASE_URL}/v0.1.2/SHA256SUMS`);
  assert.throws(
    () => buildReleaseAsset("v0.1.2", win),
    /Invalid agy-lazy version/,
  );

  assert.equal(
    getCacheDir({
      env: { LOCALAPPDATA: "C:\\Local" },
      platform: "win32",
      homedir: "C:\\User",
    }),
    path.join("C:\\Local", "agy-lazy", "cache"),
  );
  assert.equal(
    getCacheDir({
      env: { XDG_CACHE_HOME: "/xdg-cache" },
      platform: "linux",
      homedir: "/home/u",
    }),
    path.join("/xdg-cache", "agy-lazy"),
  );
  assert.equal(
    getCacheDir({
      env: {},
      platform: "darwin",
      homedir: "/Users/u",
    }),
    path.join("/Users/u", "Library", "Caches", "agy-lazy"),
  );
});

test("releasePluginRootCwd shifts cwd inside PLUGIN_ROOT to fallbackDir and handles Windows case-insensitivity", () => {
  const calls = [];
  const chdir = (dir) => calls.push(dir);

  assert.equal(
    releasePluginRootCwd({
      cwd: "/home/u/.gemini/config/plugins/agy-lazy",
      pluginRoot: "/home/u/.gemini/config/plugins/agy-lazy",
      fallbackDir: "/home/u",
      chdir,
      platform: "linux",
    }),
    true,
  );
  assert.equal(
    releasePluginRootCwd({
      cwd: "/home/u/.gemini/config/plugins/agy-lazy/scripts",
      pluginRoot: "/home/u/.gemini/config/plugins/agy-lazy",
      fallbackDir: "/home/u",
      chdir,
      platform: "linux",
    }),
    true,
  );
  assert.equal(
    releasePluginRootCwd({
      cwd: "/workspace/my-app",
      pluginRoot: "/home/u/.gemini/config/plugins/agy-lazy",
      fallbackDir: "/home/u",
      chdir,
      platform: "linux",
    }),
    false,
  );
  assert.equal(
    releasePluginRootCwd({
      cwd: "C:\\Users\\Dev\\.gemini\\config\\Plugins\\AGY-LAZY\\scripts",
      pluginRoot: "C:\\Users\\dev\\.gemini\\config\\plugins\\agy-lazy",
      fallbackDir: "C:\\Users\\dev",
      chdir,
      platform: "win32",
    }),
    true,
  );
  assert.equal(
    releasePluginRootCwd({
      cwd: "C:\\Users\\dev\\.gemini\\config\\plugins\\agy-lazy-other",
      pluginRoot: "C:\\Users\\dev\\.gemini\\config\\plugins\\agy-lazy",
      fallbackDir: "C:\\Users\\dev",
      chdir,
      platform: "win32",
    }),
    false,
  );

  assert.deepEqual(calls, ["/home/u", "/home/u", "C:\\Users\\dev"]);
});

test("binaryMatchesVersion validates exact stdout match, mismatch, and missing binary", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-plugin-ver-"));
  try {
    assert.equal(
      binaryMatchesVersion("/fake/agy-lazy", "0.1.2", {
        spawnSyncFn: () => ({ status: 0, stdout: "agy-lazy 0.1.2\n" }),
      }),
      true,
    );
    assert.equal(
      binaryMatchesVersion("/fake/agy-lazy", "0.1.2", {
        spawnSyncFn: () => ({ status: 0, stdout: "agy-lazy 0.1.2-rc.3\n" }),
      }),
      false,
    );
    assert.equal(
      binaryMatchesVersion("/fake/agy-lazy", "0.1.2", {
        spawnSyncFn: () => ({ status: 0, stdout: "agy-lazy 0.1.2-extra\n" }),
      }),
      false,
    );
    assert.equal(
      binaryMatchesVersion("/fake/agy-lazy", "0.1.2", {
        spawnSyncFn: () => ({ status: 1, stdout: "agy-lazy 0.1.2\n" }),
      }),
      false,
    );

    if (process.platform !== "win32") {
      const okScript = path.join(tmpDir, "agy-lazy-ok.sh");
      const wrongScript = path.join(tmpDir, "agy-lazy-wrong.sh");
      await fsp.writeFile(okScript, "#!/bin/sh\necho 'agy-lazy 0.1.2'\n");
      await fsp.writeFile(wrongScript, "#!/bin/sh\necho 'agy-lazy 0.1.2-rc.3'\n");
      await fsp.chmod(okScript, 0o755);
      await fsp.chmod(wrongScript, 0o755);
      assert.equal(binaryMatchesVersion(okScript, "0.1.2"), true);
      assert.equal(binaryMatchesVersion(wrongScript, "0.1.2"), false);
    }

    assert.equal(binaryMatchesVersion(process.execPath, "0.1.2"), false);
    assert.equal(
      binaryMatchesVersion(path.join(tmpDir, "missing-binary"), "0.1.2"),
      false,
    );
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("installStagedBinary handles normal rename, lock races with SHA-256 verification, and fail-closed errors", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-plugin-swap-"));
  try {
    // Normal rename writes <dest>.sha256 sidecar
    const stagedOk = path.join(tmpDir, "ok.tmp");
    const targetOk = path.join(tmpDir, "ok.bin");
    await fsp.writeFile(stagedOk, "fresh-binary-bytes");
    const okResult = await installStagedBinary(stagedOk, targetOk);
    assert.equal(okResult, targetOk);
    assert.equal(await fsp.readFile(targetOk, "utf8"), "fresh-binary-bytes");
    assert.equal(fs.existsSync(stagedOk), false);
    assert.equal(
      (await fsp.readFile(`${targetOk}.sha256`, "utf8")).trim(),
      sha256Buffer(Buffer.from("fresh-binary-bytes")),
    );

    // Simulated lock codes with identical existing file succeed, write missing sidecar, and clean staged file
    for (const code of ["EPERM", "EEXIST", "EBUSY"]) {
      const staged = path.join(tmpDir, `race-${code}.tmp`);
      const target = path.join(tmpDir, `race-${code}.bin`);
      await fsp.writeFile(staged, "identical-bytes");
      await fsp.writeFile(target, "identical-bytes");
      const err = Object.assign(new Error(`simulated ${code}`), { code });
      const res = await installStagedBinary(staged, target, {
        renameFn: async () => {
          throw err;
        },
      });
      assert.equal(res, target);
      assert.equal(fs.existsSync(staged), false);
      assert.equal(
        (await fsp.readFile(`${target}.sha256`, "utf8")).trim(),
        sha256Buffer(Buffer.from("identical-bytes")),
      );
    }

    // Simulated lock with mismatched SHA-256 fails closed
    const stagedBad = path.join(tmpDir, "mismatch.tmp");
    const targetBad = path.join(tmpDir, "mismatch.bin");
    await fsp.writeFile(stagedBad, "expected-bytes");
    await fsp.writeFile(targetBad, "tampered-bytes");
    const lockErr = Object.assign(new Error("simulated EBUSY"), {
      code: "EBUSY",
    });
    await assert.rejects(
      () =>
        installStagedBinary(stagedBad, targetBad, {
          renameFn: async () => {
            throw lockErr;
          },
        }),
      /simulated EBUSY/,
    );
    assert.equal(fs.existsSync(stagedBad), true);

    // Non-lock error rethrows immediately
    const stagedOther = path.join(tmpDir, "other.tmp");
    const targetOther = path.join(tmpDir, "other.bin");
    await fsp.writeFile(stagedOther, "bytes");
    await fsp.writeFile(targetOther, "bytes");
    const otherErr = Object.assign(new Error("disk full"), { code: "ENOSPC" });
    await assert.rejects(
      () =>
        installStagedBinary(stagedOther, targetOther, {
          renameFn: async () => {
            throw otherErr;
          },
        }),
      /disk full/,
    );
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test(
  "Windows install.ps1 performs lock-free rename-aside swap while previous binary is running and sweeps stale artifacts",
  { skip: process.platform !== "win32" },
  async () => {
    const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-ps1-swap-"));
    let holder = null;
    try {
      const installDir = path.join(tmpDir, "bin");
      await fsp.mkdir(installDir, { recursive: true });

      const staleOld = path.join(installDir, "agy-lazy.exe.old-deadbeef");
      const staleNew = path.join(installDir, "agy-lazy.exe.new-cafebabe");
      await fsp.writeFile(staleOld, "stale-old");
      await fsp.writeFile(staleNew, "stale-new");

      const binDest = path.join(installDir, "agy-lazy.exe");
      const systemCmd = path.join(
        process.env.SystemRoot || "C:\\Windows",
        "System32",
        "cmd.exe",
      );
      await fsp.copyFile(systemCmd, binDest);

      const binSrc = path.join(tmpDir, "new-agy-lazy.exe");
      await fsp.writeFile(binSrc, "new-binary-payload-rc4");

      // Hold the previous binary image open as a running process (cannot be overwritten or deleted on Windows).
      holder = spawn(binDest, ["/q", "/k"], {
        stdio: ["pipe", "ignore", "ignore"],
        windowsHide: true,
      });
      await new Promise((resolve) => setTimeout(resolve, 250));
      assert.equal(holder.exitCode, null, "dummy process exited before swap test");

      const installerText = fs.readFileSync(
        path.join(repoRoot, "wrappers", "shell", "install.ps1"),
        "utf8",
      );
      const startMarker =
        "# Sweep stale artifacts left by earlier upgrades whose previous process has exited.";
      const endMarker = 'Write-Host "Installed agy-lazy $Version to $binDest"';
      const startIdx = installerText.indexOf(startMarker);
      const endIdx = installerText.indexOf(endMarker);
      assert.ok(startIdx !== -1 && endIdx > startIdx, "Swap block not found in install.ps1");
      const swapBlock = installerText.slice(startIdx, endIdx + endMarker.length);

      const harness = [
        '$ErrorActionPreference = "Stop"',
        "Set-StrictMode -Version Latest",
        `$InstallDir = '${installDir.replaceAll("'", "''")}'`,
        `$binSrc = '${binSrc.replaceAll("'", "''")}'`,
        '$Version = "0.1.2"',
        swapBlock,
      ].join("\r\n");

      const psExe =
        spawnSync("pwsh", ["-NoProfile", "-Command", "$PSVersionTable.PSVersion.ToString()"], {
          encoding: "utf8",
        }).status === 0
          ? "pwsh"
          : "powershell.exe";
      const run = spawnSync(
        psExe,
        ["-NoProfile", "-NonInteractive", "-Command", harness],
        { encoding: "utf8" },
      );
      assert.equal(run.status, 0, run.stderr || run.stdout);
      assert.equal(fs.existsSync(staleOld), false);
      assert.equal(fs.existsSync(staleNew), false);
      assert.equal(await fsp.readFile(binDest, "utf8"), "new-binary-payload-rc4");
      assert.match(run.stdout, /previous binary is held by a running process/);
      assert.match(run.stdout, /Installed agy-lazy 0\.1\.2/);

      const remainingOld = fs
        .readdirSync(installDir)
        .filter((name) => name.startsWith("agy-lazy.exe.old-"));
      assert.equal(remainingOld.length, 1);
    } finally {
      if (holder && holder.exitCode === null) {
        holder.kill();
        await new Promise((resolve) => holder.once("close", resolve));
      }
      await fsp.rm(tmpDir, { recursive: true, force: true });
    }
  },
);

function createNdjsonHarness() {
  const stdin = new PassThrough();
  const stdout = new PassThrough();
  const stderr = new PassThrough();
  const messages = [];
  const waiters = [];
  let stdoutBuf = "";
  let stderrText = "";

  stdout.on("data", (chunk) => {
    stdoutBuf += chunk.toString("utf8");
    let idx = stdoutBuf.indexOf("\n");
    while (idx !== -1) {
      const line = stdoutBuf.slice(0, idx).replace(/\r$/, "");
      stdoutBuf = stdoutBuf.slice(idx + 1);
      if (line.trim()) {
        const msg = JSON.parse(line);
        messages.push(msg);
        for (let i = waiters.length - 1; i >= 0; i -= 1) {
          if (waiters[i].predicate(msg)) {
            const [w] = waiters.splice(i, 1);
            clearTimeout(w.timer);
            w.resolve(msg);
          }
        }
      }
      idx = stdoutBuf.indexOf("\n");
    }
  });

  const stderrWaiters = [];
  stderr.on("data", (chunk) => {
    stderrText += chunk.toString("utf8");
    for (let i = stderrWaiters.length - 1; i >= 0; i -= 1) {
      if (stderrWaiters[i].predicate(stderrText)) {
        const [w] = stderrWaiters.splice(i, 1);
        clearTimeout(w.timer);
        w.resolve(stderrText);
      }
    }
  });

  const send = (obj) => {
    stdin.write(`${JSON.stringify(obj)}\n`);
  };

  const waitForMessage = (predicate, timeoutMs = 5000) => {
    const existing = messages.find(predicate);
    if (existing) {
      return Promise.resolve(existing);
    }
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        const idx = waiters.findIndex((w) => w.resolve === resolve);
        if (idx !== -1) {
          waiters.splice(idx, 1);
        }
        reject(
          new Error(
            `Timed out waiting for NDJSON message after ${timeoutMs}ms; got=${JSON.stringify(messages)} stderr=${stderrText}`,
          ),
        );
      }, timeoutMs);
      waiters.push({ predicate, resolve, timer });
    });
  };

  const waitForStderr = (predicate, timeoutMs = 5000) => {
    if (predicate(stderrText)) {
      return Promise.resolve(stderrText);
    }
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        const idx = stderrWaiters.findIndex((w) => w.resolve === resolve);
        if (idx !== -1) {
          stderrWaiters.splice(idx, 1);
        }
        reject(
          new Error(
            `Timed out waiting for stderr match after ${timeoutMs}ms; stderr=${stderrText}`,
          ),
        );
      }, timeoutMs);
      stderrWaiters.push({ predicate, resolve, timer });
    });
  };

  return {
    stdin,
    stdout,
    stderr,
    messages,
    getStderr: () => stderrText,
    send,
    waitForMessage,
    waitForStderr,
  };
}

function buildMockMcpServerSource({
  version,
  inventoryPath = null,
  hangMarkerPath = null,
  slowMs = 0,
}) {
  return [
    'import fs from "node:fs";',
    'import readline from "node:readline";',
    `const VERSION = ${JSON.stringify(version)};`,
    `const INV_PATH = ${JSON.stringify(inventoryPath)};`,
    `const HANG_MARKER = ${JSON.stringify(hangMarkerPath)};`,
    `const SLOW_MS = ${Number(slowMs)};`,
    'const INV_TAG = INV_PATH && fs.existsSync(INV_PATH) ? JSON.parse(fs.readFileSync(INV_PATH, "utf8")).tag : "none";',
    'const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });',
    'rl.on("line", (line) => {',
    '  if (!line.trim()) return;',
    '  const msg = JSON.parse(line);',
    '  if (msg.method === "initialize") {',
    '    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { protocolVersion: "2025-03-26", serverInfo: { name: "mock", version: VERSION } } }) + "\\n");',
    '  } else if (msg.method === "tools/call") {',
    '    const toolName = msg.params?.name ?? "echo";',
    '    if (toolName === "hang") {',
    '      if (HANG_MARKER) fs.writeFileSync(HANG_MARKER, String(process.pid));',
    '      return;',
    '    }',
    '    const reply = () => {',
    '      process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { version: VERSION, pid: process.pid, invTag: INV_TAG } }) + "\\n");',
    '    };',
    '    if (toolName === "slow" && SLOW_MS > 0) {',
    '      setTimeout(reply, SLOW_MS);',
    '    } else {',
    '      reply();',
    '    }',
    '  }',
    '});',
    'process.stdin.on("end", () => process.exit(0));',
  ].join("\n");
}

function bumpMtime(filePath, offsetSeconds = 5) {
  const now = new Date(Date.now() + offsetSeconds * 1000);
  fs.utimesSync(filePath, now, now);
}

test("HMR 3-layer loader performs zero-drop live v1 -> v2 worker swap with drain and queue buffering", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-hmr-swap-"));
  let h = null;
  let loaderPromise = null;
  try {
    const serverScript = path.join(tmpDir, "mock-server.mjs");
    fs.writeFileSync(
      serverScript,
      buildMockMcpServerSource({ version: "v1", slowMs: 220 }),
    );

    h = createNdjsonHarness();
    loaderPromise = runFixedLoader({
      args: ["serve"],
      hmrModulePath: hmrPath,
      resolveBinary: async () => serverScript,
      spawnChild: (bin) =>
        spawn(process.execPath, [bin], { stdio: ["pipe", "pipe", "pipe"] }),
      stdin: h.stdin,
      stdout: h.stdout,
      stderr: h.stderr,
      pollIntervalMs: 40,
      drainTimeoutMs: 5000,
      handshakeTimeoutMs: 5000,
      inventoryPaths: [],
      manifestCandidates: [],
      env: {},
    });

    h.send({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
    await h.waitForMessage((m) => m.id === 1);
    h.send({ jsonrpc: "2.0", method: "notifications/initialized" });

    h.send({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "echo" } });
    const r2 = await h.waitForMessage((m) => m.id === 2);
    assert.equal(r2.result.version, "v1");
    const v1Pid = r2.result.pid;

    // Start an in-flight slow request on v1, then swap the script to v2 and queue id=4 during drain/swap.
    h.send({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "slow" } });
    fs.writeFileSync(
      serverScript,
      buildMockMcpServerSource({ version: "v2", slowMs: 0 }),
    );
    bumpMtime(serverScript, 2);

    await new Promise((resolve) => setTimeout(resolve, 90));
    h.send({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "echo" } });

    const r3 = await h.waitForMessage((m) => m.id === 3);
    const r4 = await h.waitForMessage((m) => m.id === 4);
    assert.equal(r3.result.version, "v1");
    assert.equal(r4.result.version, "v2");
    assert.notEqual(r4.result.pid, v1Pid);

    const initReplies = h.messages.filter((m) => m.id === 1);
    assert.equal(initReplies.length, 1, "Client must never receive duplicate initialize replies");

    // oldState stops asynchronously after newState takes over and pendingQueue flushes.
    const exitDeadline = Date.now() + 2000;
    let oldExited = false;
    while (Date.now() < exitDeadline) {
      try {
        process.kill(v1Pid, 0);
      } catch (err) {
        if (err && (err.code === "ESRCH" || err.code === "EPERM")) {
          oldExited = true;
          break;
        }
        throw err;
      }
      await new Promise((r) => setTimeout(r, 20));
    }
    assert.equal(oldExited, true, "Old v1 worker process should have exited after hot-swap");
    assert.match(h.getStderr(), /hot-swapped MCP worker \(binary\)/);

    const listChanged = h.messages.filter(
      (m) => m.method === "notifications/tools/list_changed",
    );
    assert.deepEqual(listChanged, [
      { jsonrpc: "2.0", method: "notifications/tools/list_changed" },
    ]);

    h.stdin.end();
    const exitCode = await loaderPromise;
    assert.equal(exitCode, 0);
  } finally {
    if (h) h.stdin.end();
    if (loaderPromise) await loaderPromise.catch(() => {});
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("HMR 3-layer loader hot-reloads worker when inventory.json changes", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-hmr-inv-"));
  let h = null;
  let loaderPromise = null;
  try {
    const invPath = path.join(tmpDir, "inventory.json");
    fs.writeFileSync(invPath, JSON.stringify({ tag: "initial" }));
    const serverScript = path.join(tmpDir, "mock-server.mjs");
    fs.writeFileSync(
      serverScript,
      buildMockMcpServerSource({ version: "v1", inventoryPath: invPath }),
    );

    h = createNdjsonHarness();
    loaderPromise = runFixedLoader({
      args: ["serve"],
      hmrModulePath: hmrPath,
      resolveBinary: async () => serverScript,
      spawnChild: (bin) =>
        spawn(process.execPath, [bin], { stdio: ["pipe", "pipe", "pipe"] }),
      stdin: h.stdin,
      stdout: h.stdout,
      stderr: h.stderr,
      pollIntervalMs: 40,
      inventoryPaths: [invPath],
      manifestCandidates: [],
      env: {},
    });

    h.send({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
    await h.waitForMessage((m) => m.id === 1);
    h.send({ jsonrpc: "2.0", method: "notifications/initialized" });

    h.send({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "echo" } });
    const r2 = await h.waitForMessage((m) => m.id === 2);
    assert.equal(r2.result.invTag, "initial");
    const pid1 = r2.result.pid;

    fs.writeFileSync(invPath, JSON.stringify({ tag: "reloaded-catalog" }));
    bumpMtime(invPath, 3);
    await h.waitForStderr((s) => s.includes("hot-swapped MCP worker (inventory)"));

    h.send({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "echo" } });
    const r3 = await h.waitForMessage((m) => m.id === 3);
    assert.equal(r3.result.invTag, "reloaded-catalog");
    assert.notEqual(r3.result.pid, pid1);
    assert.equal(h.messages.filter((m) => m.id === 1).length, 1);

    const listChanged = h.messages.filter(
      (m) => m.method === "notifications/tools/list_changed",
    );
    assert.deepEqual(listChanged, [
      { jsonrpc: "2.0", method: "notifications/tools/list_changed" },
    ]);

    h.stdin.end();
    assert.equal(await loaderPromise, 0);
  } finally {
    if (h) h.stdin.end();
    if (loaderPromise) await loaderPromise.catch(() => {});
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("HMR 3-layer loader rolls back to active worker on broken candidate handshake", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-hmr-rollback-"));
  let h = null;
  let loaderPromise = null;
  try {
    const serverScript = path.join(tmpDir, "mock-server.mjs");
    fs.writeFileSync(
      serverScript,
      buildMockMcpServerSource({ version: "v2" }),
    );

    h = createNdjsonHarness();
    loaderPromise = runFixedLoader({
      args: ["serve"],
      hmrModulePath: hmrPath,
      resolveBinary: async () => serverScript,
      spawnChild: (bin) =>
        spawn(process.execPath, [bin], { stdio: ["pipe", "pipe", "pipe"] }),
      stdin: h.stdin,
      stdout: h.stdout,
      stderr: h.stderr,
      pollIntervalMs: 40,
      handshakeTimeoutMs: 2000,
      inventoryPaths: [],
      manifestCandidates: [],
      env: {},
    });

    h.send({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
    await h.waitForMessage((m) => m.id === 1);
    h.send({ jsonrpc: "2.0", method: "notifications/initialized" });

    h.send({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "echo" } });
    const r2 = await h.waitForMessage((m) => m.id === 2);
    assert.equal(r2.result.version, "v2");
    const v2Pid = r2.result.pid;

    // Replace binary with invalid JSON output during initialize handshake.
    fs.writeFileSync(
      serverScript,
      'process.stdout.write("not-valid-json\\n"); setTimeout(() => process.exit(0), 200);\n',
    );
    bumpMtime(serverScript, 3);
    await h.waitForStderr((s) => s.includes("HMR rollback"));

    h.send({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "echo" } });
    const r3 = await h.waitForMessage((m) => m.id === 3);
    assert.equal(r3.result.version, "v2");
    assert.equal(r3.result.pid, v2Pid);
    assert.equal(h.messages.filter((m) => m.id === 1).length, 1);
    assert.equal(
      h.messages.filter((m) => m.method === "notifications/tools/list_changed")
        .length,
      0,
      "Rollback must not emit notifications/tools/list_changed",
    );

    h.stdin.end();
    assert.equal(await loaderPromise, 0);
  } finally {
    if (h) h.stdin.end();
    if (loaderPromise) await loaderPromise.catch(() => {});
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("HMR 3-layer loader emits -32000 on unexpected crash, respawns, and replays initialize", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-hmr-crash-"));
  let h = null;
  let loaderPromise = null;
  try {
    const hangMarkerPath = path.join(tmpDir, "hang.pid");
    const serverScript = path.join(tmpDir, "mock-server.mjs");
    fs.writeFileSync(
      serverScript,
      buildMockMcpServerSource({ version: "v1", hangMarkerPath }),
    );

    h = createNdjsonHarness();
    loaderPromise = runFixedLoader({
      args: ["serve"],
      hmrModulePath: hmrPath,
      resolveBinary: async () => serverScript,
      spawnChild: (bin) =>
        spawn(process.execPath, [bin], { stdio: ["pipe", "pipe", "pipe"] }),
      stdin: h.stdin,
      stdout: h.stdout,
      stderr: h.stderr,
      pollIntervalMs: 5000,
      inventoryPaths: [],
      manifestCandidates: [],
      env: {},
    });

    h.send({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
    await h.waitForMessage((m) => m.id === 1);
    h.send({ jsonrpc: "2.0", method: "notifications/initialized" });

    // Send a request that stays in-flight and wait until the worker receives it.
    h.send({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "hang" } });
    const deadline = Date.now() + 3000;
    while (!fs.existsSync(hangMarkerPath) && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
    assert.ok(fs.existsSync(hangMarkerPath), "Worker did not receive hang request");
    const crashedPid = Number(await fsp.readFile(hangMarkerPath, "utf8"));
    process.kill(crashedPid);

    const errFrame = await h.waitForMessage((m) => m.id === 2);
    assert.equal(errFrame.error?.code, -32000);
    assert.match(errFrame.error?.message ?? "", /exited unexpectedly/);

    h.send({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "echo" } });
    const r3 = await h.waitForMessage((m) => m.id === 3);
    assert.equal(r3.result.version, "v1");
    assert.notEqual(r3.result.pid, crashedPid);
    assert.equal(h.messages.filter((m) => m.id === 1).length, 1);

    h.stdin.end();
    assert.equal(await loaderPromise, 0);
  } finally {
    if (h) h.stdin.end();
    if (loaderPromise) await loaderPromise.catch(() => {});
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("HMR 3-layer loader self-reloads agy-lazy-hmr.mjs live and rolls back on syntax errors without dropping worker or session", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-hmr-self-"));
  let h = null;
  let loaderPromise = null;
  try {
    const serverScript = path.join(tmpDir, "mock-server.mjs");
    fs.writeFileSync(
      serverScript,
      buildMockMcpServerSource({ version: "v1" }),
    );

    const baseHmrSource = await fsp.readFile(hmrPath, "utf8");
    const tagHook = "const logStderr = (message) => {";
    assert.ok(baseHmrSource.includes(tagHook));
    const buildTaggedHmr = (tag) =>
      baseHmrSource.replace(
        tagHook,
        `if (stderr && !stderr.destroyed) stderr.write("[hmr-layer:${tag}]\\n");\n  ${tagHook}`,
      );

    const tmpHmrPath = path.join(tmpDir, "agy-lazy-hmr.mjs");
    fs.writeFileSync(tmpHmrPath, buildTaggedHmr("v1"));

    h = createNdjsonHarness();
    loaderPromise = runFixedLoader({
      args: ["serve"],
      hmrModulePath: tmpHmrPath,
      hmrAllowedDir: tmpDir,
      resolveBinary: async () => serverScript,
      spawnChild: (bin) =>
        spawn(process.execPath, [bin], { stdio: ["pipe", "pipe", "pipe"] }),
      stdin: h.stdin,
      stdout: h.stdout,
      stderr: h.stderr,
      pollIntervalMs: 40,
      inventoryPaths: [],
      manifestCandidates: [],
      env: {},
    });

    await h.waitForStderr((s) => s.includes("[hmr-layer:v1]"));
    h.send({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
    await h.waitForMessage((m) => m.id === 1);
    h.send({ jsonrpc: "2.0", method: "notifications/initialized" });

    h.send({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "echo" } });
    const r2 = await h.waitForMessage((m) => m.id === 2);
    const workerPid = r2.result.pid;

    // 1. Overwrite HMR module with broken syntax -> rollback keeps v1 & live worker!
    fs.writeFileSync(tmpHmrPath, "export function runHmrSession( { broken");
    bumpMtime(tmpHmrPath, 2);
    await h.waitForStderr((s) => s.includes("HMR module reload rollback"));

    h.send({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "echo" } });
    const r3 = await h.waitForMessage((m) => m.id === 3);
    assert.equal(r3.result.pid, workerPid, "Worker PID must stay alive across HMR rollback");

    // 2. Overwrite HMR module with valid v2 -> hot-reloads Layer 2 without killing worker!
    fs.writeFileSync(tmpHmrPath, buildTaggedHmr("v2"));
    bumpMtime(tmpHmrPath, 5);
    await h.waitForStderr(
      (s) =>
        s.includes("hot-reloaded HMR layer -> v=") &&
        s.includes("[hmr-layer:v2]"),
    );

    h.send({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "echo" } });
    const r4 = await h.waitForMessage((m) => m.id === 4);
    assert.equal(r4.result.pid, workerPid, "Worker PID must stay alive across HMR layer reload");
    assert.equal(
      h.messages.filter((m) => m.method === "notifications/tools/list_changed")
        .length,
      0,
      "JS-only reload_hmr must not emit notifications/tools/list_changed",
    );

    // 3. Kill worker after v2 reload to confirm cachedInitializeFrame survived handoff!
    process.kill(workerPid);
    await h.waitForStderr((s) => s.includes("respawning (1/5)"));
    h.send({ jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "echo" } });
    const r5 = await h.waitForMessage((m) => m.id === 5);
    assert.notEqual(r5.result.pid, workerPid);
    assert.equal(h.messages.filter((m) => m.id === 1).length, 1);

    h.stdin.end();
    assert.equal(await loaderPromise, 0);
  } finally {
    if (h) h.stdin.end();
    if (loaderPromise) await loaderPromise.catch(() => {});
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("HMR 3-layer loader suppresses notifications/tools/list_changed before client initialization", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-hmr-preinit-"));
  let h = null;
  let loaderPromise = null;
  try {
    const invPath = path.join(tmpDir, "inventory.json");
    fs.writeFileSync(invPath, JSON.stringify({ tag: "initial" }));
    const serverScript = path.join(tmpDir, "mock-server.mjs");
    fs.writeFileSync(
      serverScript,
      buildMockMcpServerSource({ version: "v1", inventoryPath: invPath }),
    );

    h = createNdjsonHarness();
    loaderPromise = runFixedLoader({
      args: ["serve"],
      hmrModulePath: hmrPath,
      resolveBinary: async () => serverScript,
      spawnChild: (bin) =>
        spawn(process.execPath, [bin], { stdio: ["pipe", "pipe", "pipe"] }),
      stdin: h.stdin,
      stdout: h.stdout,
      stderr: h.stderr,
      pollIntervalMs: 40,
      inventoryPaths: [invPath],
      manifestCandidates: [],
      env: {},
    });

    // Wait briefly so the initial worker has started before triggering an inventory swap pre-init.
    await new Promise((resolve) => setTimeout(resolve, 60));
    fs.writeFileSync(invPath, JSON.stringify({ tag: "updated-before-init" }));
    bumpMtime(invPath, 3);
    await h.waitForStderr((s) =>
      s.includes("hot-swapped MCP worker (inventory)"),
    );

    h.send({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
    await h.waitForMessage((m) => m.id === 1);
    assert.equal(
      h.messages.filter((m) => m.method === "notifications/tools/list_changed")
        .length,
      0,
      "notifications/tools/list_changed must never be emitted before initialize",
    );

    h.stdin.end();
    assert.equal(await loaderPromise, 0);
  } finally {
    if (h) h.stdin.end();
    if (loaderPromise) await loaderPromise.catch(() => {});
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("runHmrSession flushes pendingQueue strictly before lineBus buffered lines (FIFO across reload)", async () => {
  const receivedOrder = [];
  const fakeChild = Object.assign(new PassThrough(), {
    exitCode: null,
    signalCode: null,
    stdin: new PassThrough(),
    stdout: new PassThrough(),
    kill() {
      this.exitCode = 0;
      this.emit("exit", 0, null);
    },
  });
  fakeChild.stdin.on("data", (chunk) => {
    for (const line of chunk.toString("utf8").split(/\r?\n/)) {
      if (line.trim()) {
        receivedOrder.push(JSON.parse(line).id);
      }
    }
  });
  fakeChild.stdin.on("end", () => {
    fakeChild.exitCode = 0;
    fakeChild.emit("exit", 0, null);
  });

  const stdout = new PassThrough();
  const stderr = new PassThrough();
  const frameA = JSON.stringify({ jsonrpc: "2.0", id: "A", method: "tools/call", params: {} });
  const frameB = JSON.stringify({ jsonrpc: "2.0", id: "B", method: "tools/call", params: {} });

  const lineBus = {
    subscribe(sub) {
      sub.onLine(frameB);
      sub.onEnd();
      return () => {};
    },
  };

  const result = await runHmrSession({
    args: ["serve"],
    lineBus,
    stdout,
    stderr,
    pollIntervalMs: 0,
    inventoryPaths: [],
    manifestCandidates: [],
    env: {},
    state: {
      activeChild: fakeChild,
      activeBinaryPath: "mock-bin",
      pendingQueue: [frameA],
    },
  });

  assert.deepEqual(result, { action: "exit", code: 0 });
  assert.deepEqual(receivedOrder, ["A", "B"]);
});

test("collectWatchFingerprint tracks version, binary, PATH binary, inventory, and hmrModulePath changes without throwing on ENOENT", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-hmr-fp-"));
  try {
    const manifestPath = path.join(tmpDir, "plugin.json");
    const binPath = path.join(tmpDir, "agy-lazy-bin");
    const pathDir = path.join(tmpDir, "path-bin");
    const invPath = path.join(tmpDir, "inventory.json");
    const fakeHmrPath = path.join(tmpDir, "agy-lazy-hmr.mjs");
    await fsp.mkdir(pathDir, { recursive: true });
    await fsp.writeFile(manifestPath, JSON.stringify({ version: "0.1.2-rc.5" }));
    await fsp.writeFile(binPath, "bin-v1");
    await fsp.writeFile(fakeHmrPath, "export async function runHmrSession() {}");

    const env = { PATH: pathDir };
    const fp0 = await collectWatchFingerprint({
      binaryPath: binPath,
      hmrModulePath: fakeHmrPath,
      manifestCandidates: [manifestPath],
      inventoryPaths: [invPath],
      env,
      platform: process.platform,
    });

    // Version change
    await fsp.writeFile(manifestPath, JSON.stringify({ version: "0.1.2" }));
    const fpVersion = await collectWatchFingerprint({
      binaryPath: binPath,
      hmrModulePath: fakeHmrPath,
      manifestCandidates: [manifestPath],
      inventoryPaths: [invPath],
      env,
      platform: process.platform,
    });
    assert.notEqual(fpVersion, fp0);

    // Transient missing plugin.json does not throw and preserves previousVersion
    await fsp.rm(manifestPath);
    const fpMissingPreserved = await collectWatchFingerprint({
      binaryPath: binPath,
      hmrModulePath: fakeHmrPath,
      manifestCandidates: [manifestPath],
      inventoryPaths: [invPath],
      env,
      platform: process.platform,
      previousVersion: "0.1.2",
    });
    assert.equal(JSON.parse(fpMissingPreserved).version, "0.1.2");

    // Binary stat change
    fs.writeFileSync(binPath, "bin-v2-longer");
    bumpMtime(binPath, 2);
    const fpBin = await collectWatchFingerprint({
      binaryPath: binPath,
      hmrModulePath: fakeHmrPath,
      manifestCandidates: [manifestPath],
      inventoryPaths: [invPath],
      env,
      platform: process.platform,
      previousVersion: "0.1.2-rc.5",
    });
    assert.notEqual(fpBin, fpMissingPreserved);

    // PATH binary change
    const pathBinName = process.platform === "win32" ? "agy-lazy.exe" : "agy-lazy";
    const pathBinFile = path.join(pathDir, pathBinName);
    await fsp.writeFile(pathBinFile, "path-bin-v1");
    if (process.platform !== "win32") {
      await fsp.chmod(pathBinFile, 0o755);
    }
    const fpPath = await collectWatchFingerprint({
      binaryPath: binPath,
      hmrModulePath: fakeHmrPath,
      manifestCandidates: [manifestPath],
      inventoryPaths: [invPath],
      env,
      platform: process.platform,
      previousVersion: "0.1.2",
    });
    assert.notEqual(fpPath, fpBin);

    // Inventory stat change
    await fsp.writeFile(invPath, JSON.stringify({ schema_version: 1 }));
    const fpInv = await collectWatchFingerprint({
      binaryPath: binPath,
      hmrModulePath: fakeHmrPath,
      manifestCandidates: [manifestPath],
      inventoryPaths: [invPath],
      env,
      platform: process.platform,
      previousVersion: "0.1.2",
    });
    assert.notEqual(fpInv, fpPath);

    // HMR module stat change
    fs.writeFileSync(fakeHmrPath, "export async function runHmrSession() { return { action: 'exit', code: 0 }; }");
    bumpMtime(fakeHmrPath, 4);
    const fpHmr = await collectWatchFingerprint({
      binaryPath: binPath,
      hmrModulePath: fakeHmrPath,
      manifestCandidates: [manifestPath],
      inventoryPaths: [invPath],
      env,
      platform: process.platform,
      previousVersion: "0.1.2",
    });
    assert.notEqual(fpHmr, fpInv);

    // defaultInventoryPaths parses --workspace and --workspace= forms and excludes .index-stamp
    const wsA = path.join(tmpDir, "ws-a");
    const wsB = path.join(tmpDir, "ws-b");
    const fakeHome = path.join(tmpDir, "home");
    const expectedGlobal = path.join(
      fakeHome,
      ".gemini",
      "config",
      ".agy-lazy",
      "snapshots",
      "inventory.json",
    );
    assert.deepEqual(
      defaultInventoryPaths({
        args: ["serve", "--workspace", wsA],
        homedir: fakeHome,
      }),
      [
        expectedGlobal,
        path.join(wsA, ".agents", ".agy-lazy", "snapshots", "inventory.json"),
      ],
    );
    assert.deepEqual(
      defaultInventoryPaths({
        args: ["serve", `--workspace=${wsB}`],
        homedir: fakeHome,
      }),
      [
        expectedGlobal,
        path.join(wsB, ".agents", ".agy-lazy", "snapshots", "inventory.json"),
      ],
    );

    // Changing .index-stamp changes the watch fingerprint
    const stampPath = path.join(tmpDir, ".index-stamp");
    const fpBeforeStamp = await collectWatchFingerprint({
      binaryPath: binPath,
      hmrModulePath: fakeHmrPath,
      manifestCandidates: [manifestPath],
      inventoryPaths: [invPath, stampPath],
      env,
      platform: process.platform,
      previousVersion: "0.1.2",
    });
    await fsp.writeFile(stampPath, "1000:global:cua-driver\n");
    const fpAfterStamp = await collectWatchFingerprint({
      binaryPath: binPath,
      hmrModulePath: fakeHmrPath,
      manifestCandidates: [manifestPath],
      inventoryPaths: [invPath, stampPath],
      env,
      platform: process.platform,
      previousVersion: "0.1.2",
    });
    assert.notEqual(fpAfterStamp, fpBeforeStamp);
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test(
  "install.ps1 in-place plugin update writes plugin.json last without renaming plugin dir",
  { skip: process.platform !== "win32" },
  async () => {
    const tmpDir = await fsp.mkdtemp(
      path.join(os.tmpdir(), "agy-lazy-plugin-upd-"),
    );
    try {
      const extractDir = path.join(tmpDir, "extract");
      const dirName = "agy-lazy-v0.1.2-x86_64-pc-windows-msvc";
      const pluginSrc = path.join(extractDir, dirName, "plugin");
      const pluginDir = path.join(tmpDir, "plugins", "agy-lazy");
      const missingPluginDir = path.join(tmpDir, "plugins", "absent");

      const relFiles = [
        "assets/logo.svg",
        "rules/AGENTS.md",
        "mcp_config.json",
        "hooks.json",
        "scripts/agy-lazy-mcp.mjs",
        "scripts/agy-lazy-hmr.mjs",
        "scripts/agy-lazy-session-hook.mjs",
        ".antigravity-plugin/plugin.json",
      ];
      for (const rel of relFiles) {
        const srcPath = path.join(pluginSrc, rel);
        await fsp.mkdir(path.dirname(srcPath), { recursive: true });
        await fsp.writeFile(
          srcPath,
          rel.endsWith("plugin.json")
            ? JSON.stringify({ name: "agy-lazy", version: "0.1.2" })
            : `updated:${rel}`,
        );
      }
      await fsp.mkdir(path.join(pluginDir, ".antigravity-plugin"), {
        recursive: true,
      });
      await fsp.writeFile(
        path.join(pluginDir, ".antigravity-plugin", "plugin.json"),
        JSON.stringify({ name: "agy-lazy", version: "0.1.2-rc.5" }),
      );

      const installerText = fs.readFileSync(
        path.join(repoRoot, "wrappers", "shell", "install.ps1"),
        "utf8",
      );
      const startMarker =
        "# In-place live plugin update (never renames $PluginDir";
      const startIdx = installerText.indexOf(startMarker);
      const endMarker =
        'Updated Antigravity plugin in-place at $PluginDir ($Version); running HMR will hot-reload automatically."';
      const endIdx = installerText.indexOf(endMarker);
      assert.ok(startIdx !== -1 && endIdx > startIdx);
      const block = `${installerText.slice(startIdx, endIdx + endMarker.length)}\r\n    }\r\n  }`;

      const psExe =
        spawnSync("pwsh", ["-NoProfile", "-Command", "$PSVersionTable.PSVersion.ToString()"], {
          encoding: "utf8",
        }).status === 0
          ? "pwsh"
          : "powershell.exe";

      // 1. Updates all 6 files when installed and -NoPluginUpdate is false
      const runUpdate = spawnSync(
        psExe,
        [
          "-NoProfile",
          "-NonInteractive",
          "-Command",
          [
            '$ErrorActionPreference = "Stop"',
            "Set-StrictMode -Version Latest",
            "$NoPluginUpdate = $false",
            `$PluginDir = '${pluginDir.replaceAll("'", "''")}'`,
            `$extractDir = '${extractDir.replaceAll("'", "''")}'`,
            `$dirName = '${dirName}'`,
            '$Version = "0.1.2"',
            block,
          ].join("\r\n"),
        ],
        { encoding: "utf8" },
      );
      assert.equal(runUpdate.status, 0, runUpdate.stderr || runUpdate.stdout);
      assert.match(runUpdate.stdout, /Updated Antigravity plugin in-place/);
      for (const rel of relFiles) {
        assert.equal(fs.existsSync(path.join(pluginDir, rel)), true);
      }
      const updatedManifest = JSON.parse(
        await fsp.readFile(
          path.join(pluginDir, ".antigravity-plugin", "plugin.json"),
          "utf8",
        ),
      );
      assert.equal(updatedManifest.version, "0.1.2");
      const orderIdx = installerText.indexOf('"scripts\\agy-lazy-hmr.mjs"');
      const manifestIdx = installerText.indexOf('".antigravity-plugin\\plugin.json"', orderIdx);
      assert.ok(manifestIdx > orderIdx, "plugin.json must be written last");

      // 2. Skips when -NoPluginUpdate is true or plugin dir is absent
      const runSkip = spawnSync(
        psExe,
        [
          "-NoProfile",
          "-NonInteractive",
          "-Command",
          [
            '$ErrorActionPreference = "Stop"',
            "Set-StrictMode -Version Latest",
            "$NoPluginUpdate = $true",
            `$PluginDir = '${missingPluginDir.replaceAll("'", "''")}'`,
            `$extractDir = '${extractDir.replaceAll("'", "''")}'`,
            `$dirName = '${dirName}'`,
            '$Version = "0.1.2"',
            block,
          ].join("\r\n"),
        ],
        { encoding: "utf8" },
      );
      assert.equal(runSkip.status, 0, runSkip.stderr || runSkip.stdout);
      assert.equal(fs.existsSync(missingPluginDir), false);
    } finally {
      await fsp.rm(tmpDir, { recursive: true, force: true });
    }
  },
);

test("detachChildStdout pauses stdout before removing listener so chunks arriving during async detach/reattach are not dropped", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-hmr-pause-"));
  const keepAlive = setInterval(() => {}, 1000);
  try {
    const tmpHmrPath = path.join(tmpDir, "agy-lazy-hmr.mjs");
    await fsp.writeFile(tmpHmrPath, "export async function runHmrSession() {}\n");
    const initialStat = await fsp.stat(tmpHmrPath);
    const initialStamp = `${initialStat.mtimeMs}:${initialStat.size}`;

    const events = [];
    const childStdout = new PassThrough();
    const origPause = childStdout.pause.bind(childStdout);
    const origResume = childStdout.resume.bind(childStdout);
    const origRemove = childStdout.removeListener.bind(childStdout);
    const origOn = childStdout.on.bind(childStdout);

    childStdout.pause = (...a) => {
      events.push("pause");
      return origPause(...a);
    };
    childStdout.resume = (...a) => {
      events.push("resume");
      return origResume(...a);
    };
    childStdout.removeListener = (ev, ...a) => {
      if (ev === "data") {
        events.push("removeListener");
      }
      return origRemove(ev, ...a);
    };
    childStdout.on = (ev, ...a) => {
      if (ev === "data") {
        events.push("on");
      }
      return origOn(ev, ...a);
    };

    const fakeChild = Object.assign(new PassThrough(), {
      exitCode: null,
      signalCode: null,
      stdin: new PassThrough(),
      stdout: childStdout,
      kill() {
        this.exitCode = 0;
        this.emit("exit", 0, null);
      },
    });
    fakeChild.stdin.on("finish", () => {
      fakeChild.exitCode = 0;
      fakeChild.emit("exit", 0, null);
    });

    const stdout1 = new PassThrough();
    const stderr1 = new PassThrough();
    const lineBus1 = {
      subscribe() {
        return () => {};
      },
    };

    const session1Promise = runHmrSession({
      args: ["serve"],
      hmrModulePath: tmpHmrPath,
      lineBus: lineBus1,
      stdout: stdout1,
      stderr: stderr1,
      pollIntervalMs: 25,
      inventoryPaths: [],
      manifestCandidates: [],
      env: {},
      state: {
        activeChild: fakeChild,
        activeBinaryPath: "mock-bin",
        loadedHmrStamp: initialStamp,
      },
    });

    fs.writeFileSync(
      tmpHmrPath,
      "export async function runHmrSession() { return { action: 'exit', code: 0 }; }\n",
    );
    bumpMtime(tmpHmrPath, 3);

    const reloadResult = await session1Promise;
    assert.equal(reloadResult.action, "reload_hmr");

    const pauseIdx = events.indexOf("pause");
    const removeIdx = events.indexOf("removeListener");
    assert.ok(pauseIdx !== -1 && removeIdx !== -1, `Expected pause and removeListener, got ${JSON.stringify(events)}`);
    assert.ok(pauseIdx < removeIdx, `pause must happen before removeListener: ${JSON.stringify(events)}`);

    // Write response chunk while stdout is detached between HMR sessions.
    const detachedPayload = JSON.stringify({
      jsonrpc: "2.0",
      id: 77,
      result: { ok: "buffered-during-detach" },
    });
    childStdout.write(`${detachedPayload}\n`);

    const h2 = createNdjsonHarness();
    let endBus2 = null;
    const lineBus2 = {
      subscribe(sub) {
        endBus2 = sub.onEnd;
        return () => {};
      },
    };

    const session2Promise = runHmrSession({
      args: ["serve"],
      hmrModulePath: null,
      lineBus: lineBus2,
      stdout: h2.stdout,
      stderr: h2.stderr,
      pollIntervalMs: 0,
      inventoryPaths: [],
      manifestCandidates: [],
      env: {},
      state: reloadResult.state,
    });

    try {
      const delivered = await h2.waitForMessage((m) => m.id === 77);
      assert.deepEqual(delivered.result, { ok: "buffered-during-detach" });

      const onIdx = events.lastIndexOf("on");
      const resumeIdx = events.lastIndexOf("resume");
      assert.ok(onIdx !== -1 && resumeIdx > onIdx, `resume must happen after on('data'): ${JSON.stringify(events)}`);

      endBus2();
      assert.deepEqual(await session2Promise, { action: "exit", code: 0 });
    } finally {
      if (endBus2) endBus2();
      await session2Promise.catch(() => {});
    }
  } finally {
    clearInterval(keepAlive);
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("HMR drain timeout emits -32000 JSON-RPC errors and clears inFlightIds", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-hmr-drain-timeout-"));
  let h = null;
  let loaderPromise = null;
  try {
    const invPath = path.join(tmpDir, "inventory.json");
    const hangMarkerPath = path.join(tmpDir, "hang.pid");
    await fsp.writeFile(invPath, JSON.stringify({ tag: "initial" }));
    const serverScript = path.join(tmpDir, "mock-server.mjs");
    await fsp.writeFile(
      serverScript,
      buildMockMcpServerSource({ version: "v1", inventoryPath: invPath, hangMarkerPath }),
    );

    h = createNdjsonHarness();
    loaderPromise = runFixedLoader({
      args: ["serve"],
      hmrModulePath: hmrPath,
      resolveBinary: async () => serverScript,
      spawnChild: (bin) =>
        spawn(process.execPath, [bin], { stdio: ["pipe", "pipe", "pipe"] }),
      stdin: h.stdin,
      stdout: h.stdout,
      stderr: h.stderr,
      pollIntervalMs: 30,
      drainTimeoutMs: 100,
      handshakeTimeoutMs: 3000,
      inventoryPaths: [invPath],
      manifestCandidates: [],
      env: {},
    });

    h.send({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
    await h.waitForMessage((m) => m.id === 1);
    h.send({ jsonrpc: "2.0", method: "notifications/initialized" });

    // Send a hanging request so drain times out during swap.
    h.send({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "hang" } });
    const deadline = Date.now() + 3000;
    while (!fs.existsSync(hangMarkerPath) && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
    assert.ok(fs.existsSync(hangMarkerPath), "Worker did not receive hang request");

    fs.writeFileSync(invPath, JSON.stringify({ tag: "swapped-1" }));
    bumpMtime(invPath, 3);

    const timeoutErr = await h.waitForMessage((m) => m.id === 2);
    assert.equal(timeoutErr.error?.code, -32000);
    assert.match(timeoutErr.error?.message ?? "", /drain timed out/i);
    await h.waitForStderr((s) => s.includes("hot-swapped MCP worker (inventory)"));

    // Confirm new worker works and a subsequent swap does not re-emit -32000 for id=2.
    h.send({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "echo" } });
    const r3 = await h.waitForMessage((m) => m.id === 3);
    assert.equal(r3.result.invTag, "swapped-1");

    fs.writeFileSync(invPath, JSON.stringify({ tag: "swapped-2" }));
    bumpMtime(invPath, 6);
    await h.waitForStderr(
      (s) => (s.match(/hot-swapped MCP worker \(inventory\)/g) || []).length >= 2,
    );
    h.send({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "echo" } });
    await h.waitForMessage((m) => m.id === 4 && m.result?.invTag === "swapped-2");
    assert.equal(h.messages.filter((m) => m.id === 2).length, 1);

    h.stdin.end();
    assert.equal(await loaderPromise, 0);
  } finally {
    if (h) {
      h.stdin.end();
    }
    if (loaderPromise) {
      await loaderPromise.catch(() => {});
    }
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("re-initialize arriving while draining is queued, receives its response, and updates cachedInitializeId for subsequent swaps", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-hmr-init-drain-"));
  let h = null;
  let loaderPromise = null;
  try {
    const invPath = path.join(tmpDir, "inventory.json");
    fs.writeFileSync(invPath, JSON.stringify({ tag: "v1" }));
    const serverScript = path.join(tmpDir, "mock-server.mjs");
    fs.writeFileSync(
      serverScript,
      buildMockMcpServerSource({ version: "v1", inventoryPath: invPath, slowMs: 250 }),
    );

    const spawnedStdinLogs = [];
    h = createNdjsonHarness();
    loaderPromise = runFixedLoader({
      args: ["serve"],
      hmrModulePath: hmrPath,
      resolveBinary: async () => serverScript,
      spawnChild: (bin) => {
        const child = spawn(process.execPath, [bin], {
          stdio: ["pipe", "pipe", "pipe"],
        });
        const frames = [];
        spawnedStdinLogs.push(frames);
        const origWrite = child.stdin.write.bind(child.stdin);
        child.stdin.write = (chunk, ...rest) => {
          const text = Buffer.isBuffer(chunk) ? chunk.toString("utf8") : String(chunk);
          for (const line of text.split(/\r?\n/)) {
            if (line.trim()) {
              frames.push(JSON.parse(line));
            }
          }
          return origWrite(chunk, ...rest);
        };
        return child;
      },
      stdin: h.stdin,
      stdout: h.stdout,
      stderr: h.stderr,
      pollIntervalMs: 20,
      drainTimeoutMs: 2000,
      handshakeTimeoutMs: 3000,
      inventoryPaths: [invPath],
      manifestCandidates: [],
      env: {},
    });

    h.send({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
    await h.waitForMessage((m) => m.id === 1);
    h.send({ jsonrpc: "2.0", method: "notifications/initialized" });

    // Trigger slow request and hot-swap so draining === true for ~250ms.
    h.send({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "slow" } });
    fs.writeFileSync(invPath, JSON.stringify({ tag: "v2" }));
    bumpMtime(invPath, 3);

    // Wait past pollIntervalMs so performHotSwap enters draining === true while slow id=2 is in-flight.
    await new Promise((resolve) => setTimeout(resolve, 70));

    // Send a re-initialize frame (and an id-less initialize notification) plus a normal call while draining === true.
    h.send({ jsonrpc: "2.0", id: 99, method: "initialize", params: { reinit: true } });
    h.send({ jsonrpc: "2.0", method: "initialize", params: { ignoredNotification: true } });
    h.send({ jsonrpc: "2.0", id: 100, method: "tools/call", params: { name: "echo" } });

    const r2 = await h.waitForMessage((m) => m.id === 2);
    const r99 = await h.waitForMessage((m) => m.id === 99);
    const r100 = await h.waitForMessage((m) => m.id === 100);
    assert.equal(r2.result.invTag, "v1");
    assert.equal(r99.result.serverInfo?.name, "mock");
    assert.equal(r100.result.invTag, "v2");

    assert.equal(
      h.messages.filter((m) => m.id === 99).length,
      1,
      "re-initialize arriving during drain must receive exactly one response",
    );
    assert.equal(
      h.messages.filter((m) => m.id === 1).length,
      1,
      "synthetic replay initialize (id=1) must remain swallowed",
    );

    assert.equal(spawnedStdinLogs.length, 2);
    const v2Inits = spawnedStdinLogs[1].filter((m) => m.method === "initialize");
    assert.equal(v2Inits[0].id, 1, "replayHandshake must replay pre-drain cached initialize (id=1)");
    assert.equal(v2Inits[1].id, 99, "queued re-initialize (id=99) must be forwarded after swap");

    // Trigger another swap and verify cachedInitializeId updated to 99.
    fs.writeFileSync(invPath, JSON.stringify({ tag: "v3" }));
    bumpMtime(invPath, 6);
    await h.waitForStderr(
      (s) => (s.match(/hot-swapped MCP worker \(inventory\)/g) || []).length >= 2,
    );
    assert.equal(spawnedStdinLogs.length, 3);
    const v3Inits = spawnedStdinLogs[2].filter((m) => m.method === "initialize");
    assert.equal(v3Inits.length, 1);
    assert.equal(v3Inits[0].id, 99, "subsequent swap must replay updated cachedInitializeId=99");

    h.stdin.end();
    assert.equal(await loaderPromise, 0);
  } finally {
    if (h) h.stdin.end();
    if (loaderPromise) await loaderPromise.catch(() => {});
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("worker exit during swapping plus failed swap rollback respawns a fresh worker and delivers queued requests", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-hmr-swap-exit-rollback-"));
  let h = null;
  let loaderPromise = null;
  try {
    const invPath = path.join(tmpDir, "inventory.json");
    await fsp.writeFile(invPath, JSON.stringify({ tag: "v1" }));
    const serverScript = path.join(tmpDir, "mock-server.mjs");
    await fsp.writeFile(
      serverScript,
      buildMockMcpServerSource({ version: "v1", inventoryPath: invPath, slowMs: 300 }),
    );

    const spawnedChildren = [];
    let resolveCount = 0;
    h = createNdjsonHarness();
    loaderPromise = runFixedLoader({
      args: ["serve"],
      hmrModulePath: hmrPath,
      resolveBinary: async () => {
        resolveCount += 1;
        if (resolveCount === 2) {
          // Delay briefly so queued requests arrive during swapping, then fail swap -> rollback.
          await new Promise((resolve) => setTimeout(resolve, 60));
          throw new Error("simulated candidate resolve failure");
        }
        return serverScript;
      },
      spawnChild: (bin) => {
        const child = spawn(process.execPath, [bin], {
          stdio: ["pipe", "pipe", "pipe"],
        });
        spawnedChildren.push(child);
        return child;
      },
      stdin: h.stdin,
      stdout: h.stdout,
      stderr: h.stderr,
      pollIntervalMs: 25,
      drainTimeoutMs: 2000,
      handshakeTimeoutMs: 3000,
      inventoryPaths: [invPath],
      manifestCandidates: [],
      env: {},
    });

    h.send({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
    await h.waitForMessage((m) => m.id === 1);
    h.send({ jsonrpc: "2.0", method: "notifications/initialized" });

    // Start an in-flight slow request and trigger swap.
    h.send({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "slow" } });
    fs.writeFileSync(invPath, JSON.stringify({ tag: "v2" }));
    bumpMtime(invPath, 3);

    // Wait until performHotSwap enters draining/swapping, then crash the active worker.
    await new Promise((resolve) => setTimeout(resolve, 70));
    assert.equal(spawnedChildren.length, 1);
    spawnedChildren[0].kill("SIGKILL");

    const crashErr = await h.waitForMessage((m) => m.id === 2);
    assert.equal(crashErr.error?.code, -32000);
    assert.match(crashErr.error?.message ?? "", /worker exited during reload/i);

    // Send a request during failed swap/rollback; it must be delivered to the respawned worker.
    h.send({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "echo" } });

    const r3 = await h.waitForMessage((m) => m.id === 3);
    assert.equal(r3.result.invTag, "v2");
    assert.equal(spawnedChildren.length, 2);

    h.stdin.end();
    assert.equal(await loaderPromise, 0);
  } finally {
    if (h) {
      h.stdin.end();
    }
    if (loaderPromise) {
      await loaderPromise.catch(() => {});
    }
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("post-drain-timeout duplicate JSON-RPC response from old worker is suppressed", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-hmr-suppress-dup-"));
  let h = null;
  let loaderPromise = null;
  try {
    const invPath = path.join(tmpDir, "inventory.json");
    await fsp.writeFile(invPath, JSON.stringify({ tag: "v1" }));
    const serverScript = path.join(tmpDir, "mock-server.mjs");
    // Slow reply at 140ms: exceeds drainTimeoutMs (50ms), arrives while resolveBinary delays swap (250ms).
    await fsp.writeFile(
      serverScript,
      buildMockMcpServerSource({ version: "v1", inventoryPath: invPath, slowMs: 140 }),
    );

    let resolveCount = 0;
    h = createNdjsonHarness();
    loaderPromise = runFixedLoader({
      args: ["serve"],
      hmrModulePath: hmrPath,
      resolveBinary: async () => {
        resolveCount += 1;
        if (resolveCount === 2) {
          await new Promise((resolve) => setTimeout(resolve, 250));
        }
        return serverScript;
      },
      spawnChild: (bin) =>
        spawn(process.execPath, [bin], { stdio: ["pipe", "pipe", "pipe"] }),
      stdin: h.stdin,
      stdout: h.stdout,
      stderr: h.stderr,
      pollIntervalMs: 25,
      drainTimeoutMs: 50,
      handshakeTimeoutMs: 3000,
      inventoryPaths: [invPath],
      manifestCandidates: [],
      env: {},
    });

    h.send({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
    await h.waitForMessage((m) => m.id === 1);
    h.send({ jsonrpc: "2.0", method: "notifications/initialized" });

    h.send({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "slow" } });
    fs.writeFileSync(invPath, JSON.stringify({ tag: "v2" }));
    bumpMtime(invPath, 3);

    const err2 = await h.waitForMessage((m) => m.id === 2);
    assert.equal(err2.error?.code, -32000);
    assert.match(err2.error?.message ?? "", /drain timed out/i);

    await h.waitForStderr((s) => s.includes("hot-swapped MCP worker (inventory)"));
    assert.equal(
      h.messages.filter((m) => m.id === 2).length,
      1,
      "late duplicate response for id=2 after drain timeout must be suppressed",
    );

    // Reusing id=2 on a fresh request after timeout must clear suppression and deliver the response.
    h.send({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "echo" } });
    const reusedReply = await h.waitForMessage(
      (m) => m.id === 2 && m.result?.invTag === "v2",
    );
    assert.equal(reusedReply.result.invTag, "v2");

    h.stdin.end();
    assert.equal(await loaderPromise, 0);
  } finally {
    if (h) {
      h.stdin.end();
    }
    if (loaderPromise) {
      await loaderPromise.catch(() => {});
    }
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("fetchHttpsWithManualRedirects rejects intermediate https -> http hop and enforces redirect cap", async () => {
  for (const fn of [
    fetchHttpsWithManualRedirects,
    wrapperFetchHttpsWithManualRedirects,
  ]) {
    let bodyCancelled = 0;
    const calledUrls = [];
    const downgradeFetch = async (url) => {
      calledUrls.push(url);
      if (url === "https://example.com/start") {
        return {
          status: 302,
          type: "basic",
          headers: new Headers({ location: "http://downgraded.example/hop" }),
          body: {
            async cancel() {
              bodyCancelled += 1;
            },
          },
        };
      }
      if (url === "http://downgraded.example/hop") {
        return {
          status: 302,
          type: "basic",
          headers: new Headers({ location: "https://example.com/final" }),
          body: null,
        };
      }
      throw new Error(`Unexpected URL fetch: ${url}`);
    };

    await assert.rejects(
      () =>
        fn("https://example.com/start", {
          fetchImpl: downgradeFetch,
        }),
      /Refusing non-HTTPS redirect/,
    );
    assert.deepEqual(calledUrls, ["https://example.com/start"]);
    assert.equal(bodyCancelled, 1);

    // Valid HTTPS -> HTTPS redirect succeeds
    const validFetch = async (url) => {
      if (url === "https://example.com/a") {
        return {
          status: 302,
          type: "basic",
          headers: new Headers({ location: "https://cdn.example.com/b" }),
          body: { async cancel() {} },
        };
      }
      return {
        ok: true,
        status: 200,
        type: "basic",
        headers: new Headers(),
        text: async () => "ok",
      };
    };
    const okRes = await fn("https://example.com/a", { fetchImpl: validFetch });
    assert.equal(okRes.status, 200);
    assert.equal(await okRes.text(), "ok");
  }
});

test("hooks.json defines read-only SessionStart hook and session-hook script uses only Node built-ins", async () => {
  const hooksPath = path.join(repoRoot, "hooks.json");
  const hookScriptPath = path.join(repoRoot, "scripts", "agy-lazy-session-hook.mjs");
  const hooks = JSON.parse(await fsp.readFile(hooksPath, "utf8"));
  const entry = hooks["agy-lazy-drift-check"];
  assert.ok(entry && Array.isArray(entry.SessionStart) && entry.SessionStart.length === 1);
  const handler = entry.SessionStart[0];
  assert.equal(handler.type, "command");
  assert.equal(handler.command, "node ./scripts/agy-lazy-session-hook.mjs");
  assert.ok(handler.timeout > 0 && handler.timeout <= 10);

  const src = await fsp.readFile(hookScriptPath, "utf8");
  for (const match of src.matchAll(/from\s+["']([^"']+)["']/g)) {
    assert.ok(
      match[1].startsWith("node:"),
      `agy-lazy-session-hook.mjs must import only node: built-ins, got ${match[1]}`,
    );
  }
});

test("agy-lazy-session-hook.mjs fails open on clean/error/missing states and emits strict protojson on drift", async () => {
  const mod = await import("../scripts/agy-lazy-session-hook.mjs");
  const { buildSessionStartOutput, runSessionHook } = mod;

  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-hook-bin-"));
  try {
    const fakeBin = path.join(
      tmpDir,
      process.platform === "win32" ? "agy-lazy.exe" : "agy-lazy",
    );
    await fsp.writeFile(fakeBin, "#!/bin/sh\n", { mode: 0o755 });
    if (process.platform !== "win32") {
      await fsp.chmod(fakeBin, 0o755);
    }

    // Clean / invalid states -> exact empty object {}
    assert.deepEqual(buildSessionStartOutput(null), {});
    assert.deepEqual(buildSessionStartOutput({ has_drift: false }), {});
    assert.deepEqual(
      runSessionHook({ env: { AGY_LAZY_BIN: path.join(os.tmpdir(), "does-not-exist-agy-lazy") } }),
      {},
    );
    assert.deepEqual(
      runSessionHook({
        env: { AGY_LAZY_BIN: fakeBin },
        spawnFn: () => ({ status: 1, stdout: "", error: new Error("timeout") }),
      }),
      {},
    );
    assert.deepEqual(
      runSessionHook({
        env: { AGY_LAZY_BIN: fakeBin },
        spawnFn: () => ({ status: 0, stdout: "not-json" }),
      }),
      {},
    );
    assert.deepEqual(
      runSessionHook({
        env: { AGY_LAZY_BIN: fakeBin },
        spawnFn: () => ({ status: 0, stdout: JSON.stringify({ has_drift: false }) }),
      }),
      {},
    );

    // Drift detected -> exact Antigravity SessionStart protojson (no unknown top-level keys)
    const driftOut = runSessionHook({
      env: { AGY_LAZY_BIN: fakeBin },
      spawnFn: () => ({
        status: 0,
        stdout: JSON.stringify({
          has_drift: true,
          unabsorbed_plugins: ["new-plugin"],
          summary: "plugins: new-plugin",
        }),
      }),
    });
    assert.deepEqual(Object.keys(driftOut), ["injectSteps"]);
    assert.equal(driftOut.injectSteps.length, 1);
    const msg = driftOut.injectSteps[0].systemMessage;
    assert.match(msg.systemMessage, /plugins: new-plugin/);
    assert.match(msg.systemMessage, /Do NOT run sync automatically/);
    assert.match(msg.metadata.user_markdown, /plugins: new-plugin/);
    assert.match(msg.metadata.user_markdown, /agy-lazy sync --scope global --index/);
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("agy-lazy-session-hook.mjs exits cleanly within 2s even when stdin pipe stays open", async () => {
  const hookScriptPath = path.join(repoRoot, "scripts", "agy-lazy-session-hook.mjs");
  const child = spawn(process.execPath, [hookScriptPath], {
    env: {
      ...process.env,
      AGY_LAZY_BIN: path.join(os.tmpdir(), "does-not-exist-agy-lazy-open-stdin"),
    },
    stdio: ["pipe", "pipe", "pipe"],
  });

  let stdout = "";
  let stderr = "";
  child.stdout.setEncoding("utf8");
  child.stderr.setEncoding("utf8");
  child.stdout.on("data", (chunk) => {
    stdout += chunk;
  });
  child.stderr.on("data", (chunk) => {
    stderr += chunk;
  });

  // Intentionally leave child.stdin open to reproduce the Antigravity/interactive pipe case.
  const exitCode = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error("agy-lazy-session-hook.mjs hung with open stdin pipe"));
    }, 2000);
    child.once("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.once("exit", (code) => {
      clearTimeout(timer);
      resolve(code);
    });
  });

  assert.equal(exitCode, 0, stderr);
  assert.equal(stdout.trim(), "{}");
  child.stdin.destroy();
});

test("agy-lazy-session-hook.mjs sanitizes control chars and backticks in drift summary", async () => {
  const { buildSessionStartOutput, sanitizeDetail } = await import(
    "../scripts/agy-lazy-session-hook.mjs"
  );
  assert.equal(sanitizeDetail("foo\nbar\r\n`rm -rf`"), "foo bar 'rm -rf'");
  const out = buildSessionStartOutput({
    has_drift: true,
    summary: "plugins: bad\n`inject`",
  });
  const sys = out.injectSteps[0].systemMessage.systemMessage;
  assert.ok(!sys.includes("\n"), "systemMessage must stay single-line");
  assert.ok(sys.includes("'inject'"), "backticks in detail must be neutralized");
});

test("HMR post-swap newChild crash during old worker teardown triggers respawn", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-hmr-post-swap-crash-"));
  let h = null;
  let loaderPromise = null;
  try {
    const invPath = path.join(tmpDir, "inventory.json");
    await fsp.writeFile(invPath, JSON.stringify({ tag: "v1" }));
    const serverScript = path.join(tmpDir, "mock-server.mjs");
    // Slow exit on SIGTERM so oldState stays inside stopChildGracefully while newChild crashes.
    const src = buildMockMcpServerSource({ version: "v1", inventoryPath: invPath })
      .replace(
        'process.on("SIGTERM", () => process.exit(0));',
        'process.on("SIGTERM", () => setTimeout(() => process.exit(0), 220));',
      )
      .replace(
        '  } else if (msg.method === "tools/call") {',
        '  } else if (msg.method === "tools/list") {\n    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { tools: [{ name: "echo" }] } }) + "\\n");\n  } else if (msg.method === "tools/call") {',
      );
    await fsp.writeFile(serverScript, src);

    const spawnedChildren = [];
    h = createNdjsonHarness();
    loaderPromise = runFixedLoader({
      args: ["serve"],
      hmrModulePath: hmrPath,
      resolveBinary: async () => serverScript,
      spawnChild: (bin) => {
        const child = spawn(process.execPath, [bin], {
          stdio: ["pipe", "pipe", "pipe"],
        });
        spawnedChildren.push(child);
        return child;
      },
      stdin: h.stdin,
      stdout: h.stdout,
      stderr: h.stderr,
      pollIntervalMs: 25,
      drainTimeoutMs: 500,
      handshakeTimeoutMs: 3000,
      inventoryPaths: [invPath],
      manifestCandidates: [],
      env: {},
    });

    h.send({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
    await h.waitForMessage((m) => m.id === 1);
    h.send({ jsonrpc: "2.0", method: "notifications/initialized" });

    // Trigger swap to child #2.
    fs.writeFileSync(invPath, JSON.stringify({ tag: "v2" }));
    bumpMtime(invPath, 3);

    const waitForSpawn2 = async () => {
      const deadline = Date.now() + 2000;
      while (spawnedChildren.length < 2 && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 15));
      }
      assert.equal(spawnedChildren.length, 2, "expected swap worker #2 to spawn");
    };
    await waitForSpawn2();

    // Wait until child #2 completes its handshake and activeState has flipped to newState,
    // then crash child #2 while oldState is still inside stopChildGracefully (swapping === true)!
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("child #2 handshake timeout")), 2000);
      let buf = "";
      spawnedChildren[1].stdout.on("data", (chunk) => {
        buf += chunk.toString("utf8");
        if (/__agy_lazy_hmr_probe_[0-9a-f]+__/.test(buf)) {
          clearTimeout(timer);
          setTimeout(resolve, 15);
        }
      });
    });
    const child2Exited = new Promise((resolve) => spawnedChildren[1].once("exit", resolve));
    spawnedChildren[1].kill("SIGKILL");
    await child2Exited;

    // Wait briefly so HMR's finally block sees newState exited and respawns child #3,
    // then confirm the new worker answers `v2` cleanly (never stuck in pendingQueue).
    h.send({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "echo" } });
    const r2 = await h.waitForMessage((m) => m.id === 2 && Boolean(m.result));
    assert.equal(r2.result.invTag, "v2");
    assert.ok(spawnedChildren.length >= 3, "expected respawned worker #3");

    h.stdin.end();
    assert.equal(await loaderPromise, 0);
  } finally {
    if (h) {
      h.stdin.end();
    }
    if (loaderPromise) {
      await loaderPromise.catch(() => {});
    }
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("agy-lazy-session-hook.mjs sorts semver tags descending and resolves 2-level cache layout across OSes", async () => {
  const {
    compareVersionTagsDesc,
    findCachedLauncherBinary,
    resolveBinaryPath,
    runSessionHook,
    sanitizeDetail,
  } = await import("../scripts/agy-lazy-session-hook.mjs");

  const sorted = ["v0.1.0-rc.9", "v0.1.0-rc.16", "v0.1.0", "v0.1.1-rc.1", "custom"].sort(
    compareVersionTagsDesc,
  );
  assert.deepEqual(sorted, ["v0.1.1-rc.1", "v0.1.0", "v0.1.0-rc.16", "v0.1.0-rc.9", "custom"]);

  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-hook-cache-"));
  try {
    // Windows 2-level cache: %LOCALAPPDATA%\agy-lazy\cache\<tag>\<target>\agy-lazy.exe
    const localAppData = path.join(tmpDir, "LocalAppData");
    const winTriple =
      process.arch === "arm64" ? "aarch64-pc-windows-msvc" : "x86_64-pc-windows-msvc";
    const winTarget = path.join(
      localAppData,
      "agy-lazy",
      "cache",
      "v0.1.2",
      winTriple,
      "agy-lazy.exe",
    );
    const winOldRc = path.join(
      localAppData,
      "agy-lazy",
      "cache",
      "v0.1.2-rc.9",
      winTriple,
      "agy-lazy.exe",
    );
    await fsp.mkdir(path.dirname(winTarget), { recursive: true });
    await fsp.mkdir(path.dirname(winOldRc), { recursive: true });
    await fsp.writeFile(winTarget, "fake");
    await fsp.writeFile(`${winTarget}.sha256`, `${sha256Buffer(Buffer.from("fake"))}\n`, { mode: 0o644 });
    await fsp.writeFile(winOldRc, "fake");
    await fsp.writeFile(`${winOldRc}.sha256`, `${sha256Buffer(Buffer.from("fake"))}\n`, { mode: 0o644 });
    assert.equal(
      findCachedLauncherBinary({ LOCALAPPDATA: localAppData }, "win32", tmpDir),
      winTarget,
    );

    // macOS 2-level cache: ~/Library/Caches/agy-lazy/<tag>/<target>/agy-lazy
    const macHome = path.join(tmpDir, "macHome");
    const macBin = path.join(
      macHome,
      "Library",
      "Caches",
      "agy-lazy",
      "v0.1.2",
      "aarch64-apple-darwin",
      "agy-lazy",
    );
    await fsp.mkdir(path.dirname(macBin), { recursive: true });
    await fsp.writeFile(macBin, "#!/bin/sh\n");
    await fsp.chmod(macBin, 0o755);
    await fsp.writeFile(`${macBin}.sha256`, `${sha256Buffer(Buffer.from("#!/bin/sh\n"))}\n`, { mode: 0o644 });
    assert.equal(findCachedLauncherBinary({}, "darwin", macHome, { arch: "arm64" }), macBin);

    // Linux 2-level cache: $XDG_CACHE_HOME/agy-lazy/<tag>/<target>/agy-lazy
    const xdgCache = path.join(tmpDir, "xdg");
    const linuxBin = path.join(
      xdgCache,
      "agy-lazy",
      "v0.1.2",
      "x86_64-unknown-linux-musl",
      "agy-lazy",
    );
    await fsp.mkdir(path.dirname(linuxBin), { recursive: true });
    await fsp.writeFile(linuxBin, "#!/bin/sh\n");
    await fsp.chmod(linuxBin, 0o755);
    await fsp.writeFile(`${linuxBin}.sha256`, `${sha256Buffer(Buffer.from("#!/bin/sh\n"))}\n`, { mode: 0o644 });
    assert.equal(
      findCachedLauncherBinary({ XDG_CACHE_HOME: xdgCache }, "linux", tmpDir, { arch: "x64" }),
      linuxBin,
    );

    // Windows native-first resolution: prefers .exe in cache over .cmd shim on PATH.
    const shimDir = path.join(tmpDir, "shim");
    await fsp.mkdir(shimDir, { recursive: true });
    const cmdShim = path.join(shimDir, "agy-lazy.cmd");
    await fsp.writeFile(cmdShim, "@echo off\r\n");
    assert.equal(
      resolveBinaryPath(
        { PATH: shimDir, LOCALAPPDATA: localAppData },
        "win32",
        tmpDir,
      ),
      winTarget,
    );

    // Windows .cmd fallback uses ComSpec /d /s /c with windowsVerbatimArguments.
    const calls = [];
    const out = runSessionHook({
      env: { PATH: shimDir, LOCALAPPDATA: path.join(tmpDir, "empty"), ComSpec: "cmd.exe" },
      platform: "win32",
      homeDir: path.join(tmpDir, "empty-home"),
      spawnFn: (cmd, args, opts) => {
        calls.push({ cmd, args, opts });
        return {
          status: 0,
          stdout: JSON.stringify({ has_drift: true, summary: "1 direct skill(s)" }),
        };
      },
    });
    assert.equal(calls.length, 1);
    assert.equal(calls[0].cmd, "cmd.exe");
    assert.deepEqual(calls[0].args.slice(0, 3), ["/d", "/s", "/c"]);
    assert.equal(calls[0].opts.windowsVerbatimArguments, true);
    assert.ok(out.injectSteps?.[0]?.systemMessage?.systemMessage?.includes("1 direct skill(s)"));

    // Unsafe metacharacter in .cmd path is refused cleanly.
    const badCalls = [];
    const badOut = runSessionHook({
      env: { AGY_LAZY_BIN: path.join(shimDir, "bad&name.cmd") },
      platform: "win32",
      homeDir: tmpDir,
      spawnFn: () => {
        badCalls.push(1);
        return { status: 0, stdout: "{}" };
      },
    });
    assert.deepEqual(badOut, {});
    assert.equal(badCalls.length, 0);

    // BiDi, zero-width, and markdown link syntax stripped while keeping parentheses.
    assert.equal(
      sanitizeDetail("a\u202Eb\u200Bc [link](https://evil) 1 direct skill(s)"),
      "abc link(https://evil) 1 direct skill(s)",
    );

    // Real Windows temp .cmd smoke test.
    if (process.platform === "win32") {
      const smokeCmd = path.join(shimDir, "smoke.cmd");
      await fsp.writeFile(
        smokeCmd,
        '@echo off\r\necho {"has_drift":false}\r\n',
      );
      const smokeOut = runSessionHook({
        env: { AGY_LAZY_BIN: smokeCmd },
        platform: "win32",
        homeDir: tmpDir,
      });
      assert.deepEqual(smokeOut, {});
    }
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("HMR handleUnexpectedExit respawns again if replacement child crashes during fingerprint collection", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-hmr-respawn-race-"));
  let h = null;
  let loaderPromise = null;
  try {
    const invPath = path.join(tmpDir, "inventory.json");
    await fsp.writeFile(invPath, JSON.stringify({ tag: "v1" }));
    const serverScript = path.join(tmpDir, "mock-server.mjs");
    // Child #1 runs normally; Child #2 responds to initialize and tools/list probe then exits
    // while handleUnexpectedExit awaits collectWatchFingerprint; Child #3 runs normally.
    const src = buildMockMcpServerSource({ version: "v1", inventoryPath: invPath }).replace(
      '  } else if (msg.method === "tools/call") {',
      `  } else if (msg.method === "tools/list") {
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { tools: [{ name: "echo" }] } }) + "\\n", () => {
      if (process.env.CHILD_INDEX === "2") {
        setTimeout(() => process.exit(42), 2);
      }
    });
  } else if (msg.method === "tools/call") {`,
    );
    await fsp.writeFile(serverScript, src);

    const spawnedChildren = [];
    h = createNdjsonHarness();
    loaderPromise = runFixedLoader({
      args: ["serve"],
      hmrModulePath: hmrPath,
      resolveBinary: async () => serverScript,
      spawnChild: (bin) => {
        const idx = spawnedChildren.length + 1;
        const child = spawn(process.execPath, [bin], {
          stdio: ["pipe", "pipe", "pipe"],
          env: { ...process.env, CHILD_INDEX: String(idx) },
        });
        spawnedChildren.push(child);
        return child;
      },
      stdin: h.stdin,
      stdout: h.stdout,
      stderr: h.stderr,
      pollIntervalMs: 0,
      drainTimeoutMs: 500,
      handshakeTimeoutMs: 3000,
      inventoryPaths: [invPath],
      manifestCandidates: [],
      env: {},
    });

    h.send({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
    await h.waitForMessage((m) => m.id === 1);
    h.send({ jsonrpc: "2.0", method: "notifications/initialized" });

    // Crash child #1 -> spawns child #2 -> child #2 exits during/right after handshake -> must respawn child #3!
    const child1Exited = new Promise((resolve) => spawnedChildren[0].once("exit", resolve));
    spawnedChildren[0].kill("SIGKILL");
    await child1Exited;

    const waitDeadline = Date.now() + 4000;
    while (spawnedChildren.length < 3 && Date.now() < waitDeadline) {
      await new Promise((r) => setTimeout(r, 25));
    }
    assert.ok(spawnedChildren.length >= 3, `expected respawn worker #3, got ${spawnedChildren.length}`);

    h.send({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "echo" } });
    const r2 = await h.waitForMessage((m) => m.id === 2 && Boolean(m.result));
    assert.equal(r2.result.invTag, "v1");

    h.stdin.end();
    assert.equal(await loaderPromise, 0);
  } finally {
    if (h) {
      h.stdin.end();
    }
    if (loaderPromise) {
      await loaderPromise.catch(() => {});
    }
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

async function buildMockReleaseFetch({
  version = "0.1.2",
  payloadText = "verified-release-binary-bytes",
  workDir,
}) {
  const targetInfo = resolveTarget({
    platform: process.platform,
    arch: process.arch,
  });
  const asset = buildReleaseAsset(version, targetInfo);
  const stageDir = path.join(workDir, "release-stage");
  const innerDir = path.join(stageDir, asset.extractDirName);
  await fsp.mkdir(innerDir, { recursive: true });
  const binSrc = path.join(innerDir, targetInfo.binaryName);
  await fsp.writeFile(binSrc, payloadText);

  const archivePath = path.join(workDir, asset.archiveName);
  const tarArgs = targetInfo.isWindows
    ? ["-a", "-cf", archivePath, "-C", stageDir, asset.extractDirName]
    : ["-czf", archivePath, "-C", stageDir, asset.extractDirName];
  const tarBin =
    process.platform === "win32"
      ? path.join(
          process.env.SystemRoot || "C:\\Windows",
          "System32",
          "tar.exe",
        )
      : "tar";
  const tarRes = spawnSync(tarBin, tarArgs, { encoding: "utf8" });
  assert.equal(tarRes.status, 0, tarRes.stderr || tarRes.stdout);

  const archiveBytes = await fsp.readFile(archivePath);
  const sumsText = `${sha256Buffer(archiveBytes)}  ${asset.archiveName}\n`;
  let fetchCount = 0;

  const fetchImpl = async (url) => {
    fetchCount += 1;
    if (url === asset.checksumsUrl) {
      return new Response(sumsText, { status: 200 });
    }
    if (url === asset.archiveUrl) {
      return new Response(archiveBytes, { status: 200 });
    }
    return new Response("not found", { status: 404 });
  };

  return {
    targetInfo,
    asset,
    expectedBinaryDigest: sha256Buffer(Buffer.from(payloadText)),
    fetchImpl,
    getFetchCount: () => fetchCount,
  };
}

test("ensureBinary fails closed when plugin.json version is unreadable even if PATH has binary", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-ensure-nover-"));
  try {
    const pathDir = path.join(tmpDir, "bin");
    await fsp.mkdir(pathDir, { recursive: true });
    const binName = process.platform === "win32" ? "agy-lazy.exe" : "agy-lazy";
    const fakeBin = path.join(pathDir, binName);
    await fsp.writeFile(fakeBin, "unverified-path-binary");
    if (process.platform !== "win32") {
      await fsp.chmod(fakeBin, 0o755);
    }

    const badManifest = path.join(tmpDir, "corrupt-plugin.json");
    await fsp.writeFile(badManifest, "{not-valid-json");

    await assert.rejects(
      () =>
        ensureBinary({
          env: { PATH: pathDir },
          manifestCandidates: [
            path.join(tmpDir, "missing-plugin.json"),
            badManifest,
          ],
        }),
      /Missing or invalid plugin\.json manifest/,
    );
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("ensureBinary rejects/re-downloads tampered cached binary and rejects symlink cached binary", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-ensure-cache-"));
  try {
    const release = await buildMockReleaseFetch({
      version: "0.1.2",
      payloadText: "clean-verified-binary-payload",
      workDir: tmpDir,
    });
    const cacheEnv =
      process.platform === "win32"
        ? { LOCALAPPDATA: path.join(tmpDir, "local") }
        : { XDG_CACHE_HOME: path.join(tmpDir, "xdg") };
    const cacheRoot = getCacheDir({ env: cacheEnv, platform: process.platform });
    const cachedBin = path.join(
      cacheRoot,
      release.asset.tag,
      release.targetInfo.target,
      release.targetInfo.binaryName,
    );
    await fsp.mkdir(path.dirname(cachedBin), { recursive: true });

    // 1. Tampered cached binary (sidecar mismatches actual bytes) -> removed & re-downloaded
    await fsp.writeFile(cachedBin, "tampered-binary-bytes");
    await fsp.writeFile(`${cachedBin}.sha256`, `${"a".repeat(64)}\n`);

    const resolved1 = await ensureBinary({
      env: cacheEnv,
      version: "0.1.2",
      fetchImpl: release.fetchImpl,
    });
    assert.equal(resolved1, cachedBin);
    assert.equal(release.getFetchCount(), 2);
    assert.equal(
      await fsp.readFile(cachedBin, "utf8"),
      "clean-verified-binary-payload",
    );
    assert.equal(
      (await fsp.readFile(`${cachedBin}.sha256`, "utf8")).trim(),
      release.expectedBinaryDigest,
    );

    // Second call with valid sidecar uses cache without downloading
    const resolved2 = await ensureBinary({
      env: cacheEnv,
      version: "0.1.2",
      fetchImpl: release.fetchImpl,
    });
    assert.equal(resolved2, cachedBin);
    assert.equal(release.getFetchCount(), 2);

    // 2. Symlink cached binary -> unlinked without touching target & re-downloaded
    const externalTarget = path.join(tmpDir, "external-target.bin");
    await fsp.writeFile(externalTarget, "keep-external-target-intact");
    await fsp.rm(cachedBin, { force: true });
    let symlinkCreated = false;
    try {
      await fsp.symlink(externalTarget, cachedBin);
      symlinkCreated = true;
    } catch (err) {
      if (err?.code !== "EPERM" && err?.code !== "ENOTSUP") {
        throw err;
      }
    }
    if (symlinkCreated) {
      const resolved3 = await ensureBinary({
        env: cacheEnv,
        version: "0.1.2",
        fetchImpl: release.fetchImpl,
      });
      assert.equal(resolved3, cachedBin);
      assert.equal(release.getFetchCount(), 4);
      assert.equal(
        (await fsp.lstat(cachedBin)).isSymbolicLink(),
        false,
        "cached binary must not remain a symlink",
      );
      assert.equal(
        await fsp.readFile(externalTarget, "utf8"),
        "keep-external-target-intact",
      );
    }

    // 3. POSIX group/world-writable cached binary -> rejected & re-downloaded
    if (process.platform !== "win32") {
      await fsp.chmod(cachedBin, 0o777);
      const countBefore = release.getFetchCount();
      await ensureBinary({
        env: cacheEnv,
        version: "0.1.2",
        fetchImpl: release.fetchImpl,
      });
      assert.equal(release.getFetchCount(), countBefore + 2);
    }
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("loadHmrModule rejects symlink and out-of-scripts HMR modules", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-hmr-sec-"));
  try {
    const scriptsDir = path.join(tmpDir, "scripts");
    const siblingEvilDir = path.join(tmpDir, "scripts-evil");
    await fsp.mkdir(scriptsDir, { recursive: true });
    await fsp.mkdir(siblingEvilDir, { recursive: true });

    const validModule = path.join(scriptsDir, "valid-hmr.mjs");
    const outsideModule = path.join(siblingEvilDir, "evil-hmr.mjs");
    const symlinkModule = path.join(scriptsDir, "link-hmr.mjs");
    const validSrc = "export async function runHmrSession() { return { action: 'exit', code: 0 }; }\n";
    await fsp.writeFile(validModule, validSrc);
    await fsp.writeFile(outsideModule, validSrc);

    // Sibling prefix trap (scripts-evil vs scripts) must be rejected
    await assert.rejects(
      () => loadHmrModule(outsideModule, 1, { allowedDir: scriptsDir }),
      /outside scripts directory/i,
    );

    // Default allowedDir rejects modules in os.tmpdir()
    await assert.rejects(
      () => loadHmrModule(validModule, 1),
      /outside scripts directory/i,
    );

    // Valid module inside allowedDir loads cleanly
    const loaded = await loadHmrModule(validModule, 1, { allowedDir: scriptsDir });
    assert.equal(typeof loaded.mod.runHmrSession, "function");

    // Symlink inside scriptsDir must be rejected
    let symlinkCreated = false;
    try {
      await fsp.symlink(validModule, symlinkModule);
      symlinkCreated = true;
    } catch (err) {
      if (err?.code !== "EPERM" && err?.code !== "ENOTSUP") {
        throw err;
      }
    }
    if (symlinkCreated) {
      await assert.rejects(
        () => loadHmrModule(symlinkModule, 1, { allowedDir: scriptsDir }),
        /Refusing symlink HMR module/,
      );
    }

    // POSIX group/world-writable HMR module must be rejected
    if (process.platform !== "win32") {
      await fsp.chmod(validModule, 0o666);
      await assert.rejects(
        () => loadHmrModule(validModule, 2, { allowedDir: scriptsDir }),
        /Refusing group\/world-writable HMR module/,
      );
    }
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("findOnPath rejects broken symlinks and accepts valid symlinks", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-path-sym-"));
  try {
    const brokenDir = path.join(tmpDir, "broken");
    const goodDir = path.join(tmpDir, "good");
    const targetDir = path.join(tmpDir, "target");
    await fsp.mkdir(brokenDir, { recursive: true });
    await fsp.mkdir(goodDir, { recursive: true });
    await fsp.mkdir(targetDir, { recursive: true });

    const binaryName =
      process.platform === "win32" ? "agy-lazy.exe" : "agy-lazy";
    const realTarget = path.join(targetDir, binaryName);
    await fsp.writeFile(realTarget, "binary");
    if (process.platform !== "win32") {
      await fsp.chmod(realTarget, 0o755);
    }

    const brokenLink = path.join(brokenDir, binaryName);
    const goodLink = path.join(goodDir, binaryName);
    let symlinksOk = false;
    try {
      await fsp.symlink(path.join(tmpDir, "nonexistent"), brokenLink);
      await fsp.symlink(realTarget, goodLink);
      symlinksOk = true;
    } catch (err) {
      if (err?.code !== "EPERM" && err?.code !== "ENOTSUP") {
        throw err;
      }
    }

    if (symlinksOk) {
      const delimiter = process.platform === "win32" ? ";" : ":";
      const found = findOnPath({
        env: { PATH: [brokenDir, goodDir].join(delimiter) },
        platform: process.platform,
      });
      assert.equal(found, goodLink);
    }
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("rules/AGENTS.md stays under 1200 bytes and documents lazy_inspect resource companion loading", async () => {
  const raw = await fsp.readFile(path.join(repoRoot, "rules", "AGENTS.md"));
  assert.ok(raw.length < 1200, `rules/AGENTS.md is ${raw.length} bytes (>= 1200)`);
  const text = raw.toString("utf8");
  assert.match(text, /lazy_inspect/);
  assert.match(text, /resource/);
  assert.match(text, /resources\/read/);
});

test("loader and installer scripts avoid predictable PID temp filenames", async () => {
  const mcpSrc = await fsp.readFile(launcherPath, "utf8");
  const wrapperSrc = await fsp.readFile(
    path.join(repoRoot, "wrappers", "node", "bin", "agy-lazy.mjs"),
    "utf8",
  );
  const installShSrc = await fsp.readFile(
    path.join(repoRoot, "wrappers", "shell", "install.sh"),
    "utf8",
  );
  assert.doesNotMatch(mcpSrc, /\.tmp-\$\{process\.pid\}/);
  assert.doesNotMatch(wrapperSrc, /\.tmp-\$\{process\.pid\}/);
  assert.doesNotMatch(installShSrc, /\.\$\$/);
  assert.match(installShSrc, /mktemp\s+"\$\{INSTALL_DIR\}\/\.agy-lazy\.new\.X+"/);
  assert.match(installShSrc, /mktemp\s+"\$\{dst_parent\}\/\.agy-lazy-upd\.X+"/);
});

test("agy-lazy-session-hook.mjs rejects cached binary without .sha256 sidecar or with mismatched digest", async () => {
  const { findCachedLauncherBinary, resolveBinaryPath } = await import(
    "../scripts/agy-lazy-session-hook.mjs"
  );
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-hook-sec-"));
  try {
    const isWin = process.platform === "win32";
    const exeName = isWin ? "agy-lazy.exe" : "agy-lazy";
    const targetTriple = isWin
      ? process.arch === "arm64"
        ? "aarch64-pc-windows-msvc"
        : "x86_64-pc-windows-msvc"
      : process.platform === "darwin"
        ? process.arch === "arm64"
          ? "aarch64-apple-darwin"
          : "x86_64-apple-darwin"
        : process.arch === "arm64"
          ? "aarch64-unknown-linux-musl"
          : "x86_64-unknown-linux-musl";
    const cacheEnv = isWin
      ? { LOCALAPPDATA: path.join(tmpDir, "local") }
      : process.platform === "darwin"
        ? {}
        : { XDG_CACHE_HOME: path.join(tmpDir, "xdg") };
    const cacheRoot = isWin
      ? path.join(cacheEnv.LOCALAPPDATA, "agy-lazy", "cache")
      : process.platform === "darwin"
        ? path.join(tmpDir, "Library", "Caches", "agy-lazy")
        : path.join(cacheEnv.XDG_CACHE_HOME, "agy-lazy");

    // 1. Missing .sha256 sidecar -> rejected
    const missingSidecarBin = path.join(cacheRoot, "v0.1.3", targetTriple, exeName);
    await fsp.mkdir(path.dirname(missingSidecarBin), { recursive: true });
    await fsp.writeFile(missingSidecarBin, "unverified-binary");
    if (!isWin) {
      await fsp.chmod(missingSidecarBin, 0o755);
    }
    assert.equal(
      findCachedLauncherBinary(cacheEnv, process.platform, tmpDir),
      null,
    );
    assert.equal(
      resolveBinaryPath({ ...cacheEnv, PATH: "" }, process.platform, tmpDir),
      null,
    );

    // 2. Mismatched .sha256 digest -> rejected
    await fsp.writeFile(`${missingSidecarBin}.sha256`, `${"0".repeat(64)}\n`, { mode: 0o644 });
    assert.equal(
      findCachedLauncherBinary(cacheEnv, process.platform, tmpDir),
      null,
    );

    // 3. Uppercase 64-hex .sha256 -> rejected (requires lowercase 64-hex)
    const upperDigest = sha256Buffer(Buffer.from("unverified-binary")).toUpperCase();
    await fsp.writeFile(`${missingSidecarBin}.sha256`, `${upperDigest}\n`, { mode: 0o644 });
    assert.equal(
      findCachedLauncherBinary(cacheEnv, process.platform, tmpDir),
      null,
    );

    // 4. Valid older version v0.1.2 is selected when v0.1.3 sidecar is untrusted
    const validOldBin = path.join(cacheRoot, "v0.1.2", targetTriple, exeName);
    await fsp.mkdir(path.dirname(validOldBin), { recursive: true });
    await fsp.writeFile(validOldBin, "trusted-v0.1.2");
    if (!isWin) {
      await fsp.chmod(validOldBin, 0o755);
    }
    await fsp.writeFile(
      `${validOldBin}.sha256`,
      `${sha256Buffer(Buffer.from("trusted-v0.1.2"))}\n`,
      { mode: 0o644 },
    );
    assert.equal(
      findCachedLauncherBinary(cacheEnv, process.platform, tmpDir),
      validOldBin,
    );

    // 5. Symlinked cached binary -> rejected
    const symlinkDir = path.join(cacheRoot, "v0.1.4", targetTriple);
    await fsp.mkdir(symlinkDir, { recursive: true });
    const symlinkBin = path.join(symlinkDir, exeName);
    let symlinkCreated = false;
    try {
      await fsp.symlink(validOldBin, symlinkBin);
      symlinkCreated = true;
    } catch (err) {
      if (err?.code !== "EPERM" && err?.code !== "ENOTSUP") {
        throw err;
      }
    }
    if (symlinkCreated) {
      await fsp.writeFile(
        `${symlinkBin}.sha256`,
        `${sha256Buffer(Buffer.from("trusted-v0.1.2"))}\n`,
        { mode: 0o644 },
      );
      assert.equal(
        findCachedLauncherBinary(cacheEnv, process.platform, tmpDir),
        validOldBin,
      );
    }

    // 6. POSIX group/world-writable binary -> rejected on POSIX hosts
    if (!isWin) {
      await fsp.chmod(validOldBin, 0o777);
      assert.equal(
        findCachedLauncherBinary(cacheEnv, process.platform, tmpDir),
        null,
      );
    }
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("install.sh enforces --proto '=https' and --proto-redir '=https' on curl downloads", async () => {
  const installShSrc = await fsp.readFile(
    path.join(repoRoot, "wrappers", "shell", "install.sh"),
    "utf8",
  );
  assert.match(installShSrc, /curl\b[^\n]*--proto '=https'/);
  assert.match(installShSrc, /curl\b[^\n]*--proto-redir '=https'/);
});

test("isTrustedRegularStat(stat, platform) checks 0o022 mode bits regardless of host OS", () => {
  const regularClean = {
    isSymbolicLink: () => false,
    isFile: () => true,
    mode: 0o100755,
  };
  const regularGroupWritable = {
    isSymbolicLink: () => false,
    isFile: () => true,
    mode: 0o100775,
  };
  const regularWorldWritable = {
    isSymbolicLink: () => false,
    isFile: () => true,
    mode: 0o100757,
  };
  const symlinkStat = {
    isSymbolicLink: () => true,
    isFile: () => false,
    mode: 0o120755,
  };

  assert.equal(isTrustedRegularStat(regularClean, "linux"), true);
  assert.equal(isTrustedRegularStat(regularGroupWritable, "linux"), false);
  assert.equal(isTrustedRegularStat(regularWorldWritable, "linux"), false);
  assert.equal(isTrustedRegularStat(regularGroupWritable, "darwin"), false);
  assert.equal(isTrustedRegularStat(regularGroupWritable, "win32"), true);
  assert.equal(isTrustedRegularStat(symlinkStat, "linux"), false);
});

test("HMR tools/list SHA-256 digest gate suppresses spurious notifications/tools/list_changed and emits on real schema delta", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-hmr-digest-"));
  let h = null;
  let loaderPromise = null;
  try {
    const invPath = path.join(tmpDir, "inventory.json");
    fs.writeFileSync(invPath, JSON.stringify({ tag: "v1" }));
    const toolsFile = path.join(tmpDir, "tools.json");
    fs.writeFileSync(
      toolsFile,
      JSON.stringify({
        tools: [{ name: "lazy_find", description: "find", inputSchema: { type: "object" } }],
      }),
    );

    const serverScript = path.join(tmpDir, "digest-server.mjs");
    fs.writeFileSync(
      serverScript,
      [
        'import fs from "node:fs";',
        'import readline from "node:readline";',
        `const TOOLS_FILE = ${JSON.stringify(toolsFile)};`,
        `const INV_PATH = ${JSON.stringify(invPath)};`,
        'const INV_TAG = JSON.parse(fs.readFileSync(INV_PATH, "utf8")).tag;',
        'const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });',
        'rl.on("line", (line) => {',
        '  if (!line.trim()) return;',
        '  const msg = JSON.parse(line);',
        '  if (msg.method === "initialize") {',
        '    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { protocolVersion: "2025-03-26", serverInfo: { name: "digest-mock", version: "1.0.0" } } }) + "\\n");',
        '  } else if (msg.method === "tools/list") {',
        '    const tools = JSON.parse(fs.readFileSync(TOOLS_FILE, "utf8"));',
        '    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: tools }) + "\\n");',
        '  } else if (msg.method === "tools/call") {',
        '    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { tag: INV_TAG, pid: process.pid } }) + "\\n");',
        '  }',
        '});',
        'process.stdin.on("end", () => process.exit(0));',
      ].join("\n"),
    );

    h = createNdjsonHarness();
    loaderPromise = runFixedLoader({
      args: ["serve"],
      hmrModulePath: hmrPath,
      resolveBinary: async () => serverScript,
      spawnChild: (bin) =>
        spawn(process.execPath, [bin], { stdio: ["pipe", "pipe", "pipe"] }),
      stdin: h.stdin,
      stdout: h.stdout,
      stderr: h.stderr,
      pollIntervalMs: 30,
      inventoryPaths: [invPath],
      manifestCandidates: [],
      env: {},
    });

    h.send({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
    await h.waitForMessage((m) => m.id === 1);
    h.send({ jsonrpc: "2.0", method: "notifications/initialized" });
    h.send({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} });
    await h.waitForMessage((m) => m.id === 2);

    // Swap with identical canonical tools/list -> MUST suppress notifications/tools/list_changed!
    fs.writeFileSync(
      toolsFile,
      JSON.stringify({
        tools: [{ inputSchema: { type: "object" }, description: "find", name: "lazy_find" }],
      }),
    );
    fs.writeFileSync(invPath, JSON.stringify({ tag: "v2" }));
    bumpMtime(invPath, 3);
    await h.waitForStderr((s) => s.includes("hot-swapped MCP worker (inventory)"));
    assert.equal(
      h.messages.filter((m) => m.method === "notifications/tools/list_changed").length,
      0,
      "identical canonical tools/list must suppress notifications/tools/list_changed",
    );

    // Swap with changed tools/list -> MUST emit notifications/tools/list_changed once!
    fs.writeFileSync(
      toolsFile,
      JSON.stringify({
        tools: [
          { name: "lazy_find", description: "find", inputSchema: { type: "object" } },
          { name: "lazy_inspect", description: "inspect", inputSchema: { type: "object" } },
        ],
      }),
    );
    fs.writeFileSync(invPath, JSON.stringify({ tag: "v3" }));
    bumpMtime(invPath, 6);
    await h.waitForMessage((m) => m.method === "notifications/tools/list_changed");
    assert.equal(
      h.messages.filter((m) => m.method === "notifications/tools/list_changed").length,
      1,
    );

    // Confirm probe ID never leaked to client stdout.
    assert.equal(
      h.messages.some((m) =>
        /^__agy_lazy_hmr_probe_[0-9a-f]+__$/.test(String(m.id ?? "")),
      ),
      false,
    );

    h.stdin.end();
    assert.equal(await loaderPromise, 0);
  } finally {
    if (h) h.stdin.end();
    if (loaderPromise) await loaderPromise.catch(() => {});
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("HMR rolls back when candidate worker crashes or emits corrupt stdout during tools/list probe", async () => {
  for (const mode of ["crash", "corrupt"]) {
    const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), `agy-hmr-probe-${mode}-`));
    let h = null;
    let loaderPromise = null;
    try {
      const serverScript = path.join(tmpDir, "probe-fail-server.mjs");
      fs.writeFileSync(serverScript, buildMockMcpServerSource({ version: "v1" }));

      h = createNdjsonHarness();
      loaderPromise = runFixedLoader({
        args: ["serve"],
        hmrModulePath: hmrPath,
        resolveBinary: async () => serverScript,
        spawnChild: (bin) =>
          spawn(process.execPath, [bin], { stdio: ["pipe", "pipe", "pipe"] }),
        stdin: h.stdin,
        stdout: h.stdout,
        stderr: h.stderr,
        pollIntervalMs: 30,
        handshakeTimeoutMs: 2000,
        toolsListProbeTimeoutMs: 2000,
        inventoryPaths: [],
        manifestCandidates: [],
        env: {},
      });

      h.send({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
      await h.waitForMessage((m) => m.id === 1);
      h.send({ jsonrpc: "2.0", method: "notifications/initialized" });
      h.send({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "echo" } });
      const r2 = await h.waitForMessage((m) => m.id === 2);
      assert.equal(r2.result.version, "v1");
      const v1Pid = r2.result.pid;

      const probeBehavior =
        mode === "crash"
          ? "process.exit(1);"
          : 'process.stdout.write("corrupt-probe-output\\n");';
      fs.writeFileSync(
        serverScript,
        [
          'import readline from "node:readline";',
          'const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });',
          'rl.on("line", (line) => {',
          '  if (!line.trim()) return;',
          '  const msg = JSON.parse(line);',
          '  if (msg.method === "initialize") {',
          '    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { protocolVersion: "2025-03-26", serverInfo: { name: "probe-fail", version: "2.0.0" } } }) + "\\n");',
          '  } else if (msg.method === "tools/list") {',
          `    ${probeBehavior}`,
          '  }',
          '});',
          'process.stdin.on("end", () => process.exit(0));',
        ].join("\n"),
      );
      bumpMtime(serverScript, 3);
      await h.waitForStderr((s) => s.includes("HMR rollback"));

      h.send({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "echo" } });
      const r3 = await h.waitForMessage((m) => m.id === 3);
      assert.equal(r3.result.version, "v1");
      assert.equal(r3.result.pid, v1Pid, `mode=${mode} must keep active worker`);
      assert.equal(
        h.messages.filter((m) => m.method === "notifications/tools/list_changed").length,
        0,
        `mode=${mode} rollback must not emit notifications/tools/list_changed`,
      );

      h.stdin.end();
      assert.equal(await loaderPromise, 0);
    } finally {
      if (h) h.stdin.end();
      if (loaderPromise) await loaderPromise.catch(() => {});
      await fsp.rm(tmpDir, { recursive: true, force: true });
    }
  }
});

test("session-hook prefers v<pluginVersion> cached binary over newer SemVer tag and reports version skew", async () => {
  const {
    detectVersionSkew,
    findCachedLauncherBinary,
    readInstalledPluginVersion,
    runSessionHook,
  } = await import("../scripts/agy-lazy-session-hook.mjs");

  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-hook-pref-"));
  try {
    const isWin = process.platform === "win32";
    const exeName = isWin ? "agy-lazy.exe" : "agy-lazy";
    const targetTriple = isWin
      ? process.arch === "arm64"
        ? "aarch64-pc-windows-msvc"
        : "x86_64-pc-windows-msvc"
      : process.platform === "darwin"
        ? process.arch === "arm64"
          ? "aarch64-apple-darwin"
          : "x86_64-apple-darwin"
        : process.arch === "arm64"
          ? "aarch64-unknown-linux-musl"
          : "x86_64-unknown-linux-musl";
    const cacheEnv = isWin
      ? { LOCALAPPDATA: path.join(tmpDir, "local"), PATH: "" }
      : process.platform === "darwin"
        ? { PATH: "" }
        : { XDG_CACHE_HOME: path.join(tmpDir, "xdg"), PATH: "" };
    const cacheRoot = isWin
      ? path.join(cacheEnv.LOCALAPPDATA, "agy-lazy", "cache")
      : process.platform === "darwin"
        ? path.join(tmpDir, "Library", "Caches", "agy-lazy")
        : path.join(cacheEnv.XDG_CACHE_HOME, "agy-lazy");

    const v020 = path.join(cacheRoot, "v0.2.0", targetTriple, exeName);
    const v050 = path.join(cacheRoot, "v0.5.0", targetTriple, exeName);
    for (const [bin, content] of [
      [v020, "bin-020"],
      [v050, "bin-050"],
    ]) {
      await fsp.mkdir(path.dirname(bin), { recursive: true });
      await fsp.writeFile(bin, content);
      if (!isWin) {
        await fsp.chmod(bin, 0o755);
      }
      await fsp.writeFile(`${bin}.sha256`, `${sha256Buffer(Buffer.from(content))}\n`, { mode: 0o644 });
    }

    // Without preferredVersion, descending SemVer picks v0.5.0.
    assert.equal(
      findCachedLauncherBinary(cacheEnv, process.platform, tmpDir),
      v050,
    );
    // With preferredVersion 0.2.0, v0.2.0 is chosen first over v0.5.0.
    assert.equal(
      findCachedLauncherBinary(cacheEnv, process.platform, tmpDir, {
        preferredVersion: "0.2.0",
      }),
      v020,
    );
    // When preferredVersion is missing from cache, falls back to descending SemVer (v0.5.0).
    assert.equal(
      findCachedLauncherBinary(cacheEnv, process.platform, tmpDir, {
        preferredVersion: "0.3.0",
      }),
      v050,
    );

    // detectVersionSkew reports skew only when cached tag != plugin version.
    assert.equal(
      detectVersionSkew(v020, "0.2.0", {
        env: cacheEnv,
        platform: process.platform,
        homeDir: tmpDir,
      }),
      null,
    );
    const skew = detectVersionSkew(v050, "0.3.0", {
      env: cacheEnv,
      platform: process.platform,
      homeDir: tmpDir,
    });
    assert.match(skew, /v0\.5\.0.*v0\.3\.0/);

    // runSessionHook reads manifestCandidates, prefers v0.2.0, and includes skew note when skewed.
    const manifestPath = path.join(tmpDir, "plugin.json");
    await fsp.writeFile(manifestPath, JSON.stringify({ version: "0.2.0" }));
    assert.equal(readInstalledPluginVersion([manifestPath]), "0.2.0");

    const seenBins = [];
    const matchedOut = runSessionHook({
      env: cacheEnv,
      platform: process.platform,
      homeDir: tmpDir,
      manifestCandidates: [manifestPath],
      spawnFn: (bin) => {
        seenBins.push(bin);
        return {
          status: 0,
          stdout: JSON.stringify({ has_drift: true, summary: "1 plugin(s)" }),
        };
      },
    });
    assert.deepEqual(seenBins, [v020]);
    assert.doesNotMatch(
      matchedOut.injectSteps[0].systemMessage.systemMessage,
      /differs from installed plugin/,
    );

    // Update plugin.json to 0.3.0 (not in cache) -> falls back to v0.5.0 and includes skew note.
    await fsp.writeFile(manifestPath, JSON.stringify({ version: "0.3.0" }));
    const skewBins = [];
    const skewOut = runSessionHook({
      env: cacheEnv,
      platform: process.platform,
      homeDir: tmpDir,
      manifestCandidates: [manifestPath],
      spawnFn: (bin) => {
        skewBins.push(bin);
        return {
          status: 0,
          stdout: JSON.stringify({ has_drift: true, summary: "1 plugin(s)" }),
        };
      },
    });
    assert.deepEqual(skewBins, [v050]);
    assert.deepEqual(Object.keys(skewOut), ["injectSteps"]);
    assert.match(
      skewOut.injectSteps[0].systemMessage.systemMessage,
      /cached binary v0\.5\.0 differs from installed plugin v0\.3\.0/,
    );
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("AGY_LAZY_BASE_URL accepts https:// and rejects http://, credentials, and fragments", async () => {
  const win = resolveTarget({ platform: "win32", arch: "x64" });
  const custom = buildReleaseAsset("0.3.0", win, {
    env: { AGY_LAZY_BASE_URL: "https://mirror.example.com/releases/" },
  });
  assert.equal(
    custom.archiveUrl,
    "https://mirror.example.com/releases/v0.3.0/agy-lazy-v0.3.0-x86_64-pc-windows-msvc.zip",
  );
  assert.equal(
    custom.checksumsUrl,
    "https://mirror.example.com/releases/v0.3.0/SHA256SUMS",
  );

  for (const bad of [
    "http://mirror.example.com/releases",
    "https://user:pass@mirror.example.com/releases",
    "https://mirror.example.com/releases#frag",
    "https://mirror.example.com/releases?token=1",
    "   ",
  ]) {
    assert.throws(
      () => resolveReleaseBaseUrl({ env: { AGY_LAZY_BASE_URL: bad } }),
      /AGY_LAZY_BASE_URL/,
    );
    assert.throws(
      () =>
        buildReleaseAsset("0.3.0", win, { env: { AGY_LAZY_BASE_URL: bad } }),
      /AGY_LAZY_BASE_URL/,
    );
  }

  let fetchCalls = 0;
  await assert.rejects(
    () =>
      ensureBinary({
        env: { AGY_LAZY_BASE_URL: "http://insecure.example.com/dl" },
        version: "0.3.0",
        fetchImpl: async () => {
          fetchCalls += 1;
          return new Response("ok", { status: 200 });
        },
      }),
    /AGY_LAZY_BASE_URL must use https:\/\//,
  );
  assert.equal(fetchCalls, 0);
});

test("fetchHttpsWithManualRedirects retries transient 503 -> 200 with exponential backoff", async () => {
  for (const fn of [
    fetchHttpsWithManualRedirects,
    wrapperFetchHttpsWithManualRedirects,
  ]) {
    let attempts = 0;
    let cancelledBodies = 0;
    const timestamps = [];
    const res = await fn("https://example.com/retry.txt", {
      fetchImpl: async () => {
        attempts += 1;
        timestamps.push(Date.now());
        if (attempts <= 2) {
          return {
            ok: false,
            status: 503,
            type: "basic",
            headers: new Headers(),
            body: {
              async cancel() {
                cancelledBodies += 1;
              },
            },
          };
        }
        return {
          ok: true,
          status: 200,
          type: "basic",
          headers: new Headers(),
          text: async () => "recovered",
        };
      },
    });
    assert.equal(res.status, 200);
    assert.equal(await res.text(), "recovered");
    assert.equal(attempts, 3);
    assert.equal(cancelledBodies, 2);
    // Default backoff: 250ms then 500ms (>= 600ms total elapsed across 2 retries).
    assert.ok(timestamps[2] - timestamps[0] >= 550);

    // Exhausted 503 returns final 503 without extra retries.
    let exhaustedCalls = 0;
    const res503 = await fn("https://example.com/down", {
      retryBaseDelayMs: 5,
      fetchImpl: async () => {
        exhaustedCalls += 1;
        return { ok: false, status: 503, type: "basic", headers: new Headers() };
      },
    });
    assert.equal(res503.status, 503);
    assert.equal(exhaustedCalls, 3);

    // 404 is not retried.
    let notFoundCalls = 0;
    const res404 = await fn("https://example.com/missing", {
      retryBaseDelayMs: 5,
      fetchImpl: async () => {
        notFoundCalls += 1;
        return { ok: false, status: 404, type: "basic", headers: new Headers() };
      },
    });
    assert.equal(res404.status, 404);
    assert.equal(notFoundCalls, 1);

    // Transient network error retries and recovers.
    let netAttempts = 0;
    const resNet = await fn("https://example.com/net", {
      retryBaseDelayMs: 5,
      fetchImpl: async () => {
        netAttempts += 1;
        if (netAttempts === 1) {
          throw new TypeError("fetch failed");
        }
        return { ok: true, status: 200, type: "basic", headers: new Headers() };
      },
    });
    assert.equal(resNet.status, 200);
    assert.equal(netAttempts, 2);
  }
});

test("install.ps1 supports -AddToPath, ARM64 mapping, -BaseUrl HTTPS validation, and offline -ArchivePath install", async () => {
  const ps1Path = path.join(repoRoot, "wrappers", "shell", "install.ps1");
  const ps1Src = await fsp.readFile(ps1Path, "utf8");
  assert.match(ps1Src, /\[switch\]\$AddToPath/);
  assert.match(ps1Src, /Architecture\]::Arm64[\s\S]*aarch64-pc-windows-msvc/);
  assert.match(ps1Src, /HTTPS_PROXY/);
  assert.match(ps1Src, /HTTP_PROXY/);
  // Must not unconditionally index HttpResponseHeaders["Location"] before duck-typing.
  assert.doesNotMatch(ps1Src, /\$resp\.Headers\["Location"\]/);
  const locStart = ps1Src.indexOf("$location = $null");
  const locEnd = ps1Src.indexOf('if ([string]::IsNullOrWhiteSpace($location))', locStart);
  assert.ok(locStart !== -1 && locEnd > locStart, "expected Location extraction block in install.ps1");
  const locBlock = ps1Src.slice(locStart, locEnd);

  if (process.platform !== "win32") {
    return;
  }

  const psExe =
    spawnSync("pwsh", ["-NoProfile", "-Command", "$PSVersionTable.PSVersion.ToString()"], {
      encoding: "utf8",
    }).status === 0
      ? "pwsh"
      : "powershell.exe";

  // Verify extracted Location extraction works under StrictMode against both HttpResponseHeaders and WebHeaderCollection.
  const psCandidates = [];
  for (const exe of ["pwsh", "powershell.exe"]) {
    if (
      spawnSync(exe, ["-NoProfile", "-Command", "$PSVersionTable.PSVersion.ToString()"], {
        encoding: "utf8",
      }).status === 0
    ) {
      psCandidates.push(exe);
    }
  }
  assert.ok(psCandidates.length >= 1);
  for (const exe of psCandidates) {
    const locCheck = spawnSync(
      exe,
      [
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        [
          '$ErrorActionPreference = "Stop"',
          "Set-StrictMode -Version Latest",
          'try { Add-Type -AssemblyName System.Net.Http -ErrorAction Stop } catch {}',
          '$httpResp = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::Found)',
          '$httpResp.Headers.Location = [System.Uri]::new("https://objects.githubusercontent.com/test.zip")',
          '$resp = $httpResp',
          locBlock,
          'if ($location -ne "https://objects.githubusercontent.com/test.zip") { throw "HttpResponseHeaders mismatch: $location" }',
          '$whc = [System.Net.WebHeaderCollection]::new()',
          '$whc.Add("Location", "https://objects.githubusercontent.com/test.zip")',
          '$resp = [pscustomobject]@{ Headers = $whc }',
          locBlock,
          'if ($location -ne "https://objects.githubusercontent.com/test.zip") { throw "WebHeaderCollection mismatch: $location" }',
          'Write-Output "LOC_OK"',
        ].join("\r\n"),
      ],
      { encoding: "utf8" },
    );
    assert.equal(locCheck.status, 0, `${exe}: ${locCheck.stderr || locCheck.stdout}`);
    assert.match(locCheck.stdout, /LOC_OK/);
  }

  // 1. Validate parameter binding syntax including -AddToPath, -BaseUrl, -ArchivePath, -Sha256SumsPath, -Proxy.
  const paramCheck = spawnSync(
    psExe,
    [
      "-NoProfile",
      "-NonInteractive",
      "-Command",
      `$cmd = Get-Command '${ps1Path.replaceAll("'", "''")}'; ($cmd.Parameters.Keys -join ',')`,
    ],
    { encoding: "utf8" },
  );
  assert.equal(paramCheck.status, 0, paramCheck.stderr);
  for (const name of ["AddToPath", "BaseUrl", "ArchivePath", "Sha256SumsPath", "Proxy"]) {
    assert.match(paramCheck.stdout, new RegExp(`\\b${name}\\b`));
  }

  // 2. Reject non-HTTPS -BaseUrl.
  const badBaseUrl = spawnSync(
    psExe,
    [
      "-NoProfile",
      "-NonInteractive",
      "-File",
      ps1Path,
      "-BaseUrl",
      "http://insecure.example.com/releases",
    ],
    { encoding: "utf8" },
  );
  assert.notEqual(badBaseUrl.status, 0);
  assert.match(badBaseUrl.stderr + badBaseUrl.stdout, /https:\/\//i);

  // 3. Offline install via -ArchivePath + -Sha256SumsPath without network.
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-ps1-offline-"));
  try {
    const version = "0.3.0";
    const archMap = { x64: "x86_64-pc-windows-msvc", arm64: "aarch64-pc-windows-msvc" };
    const target = archMap[process.arch];
    assert.ok(target, `unexpected test arch ${process.arch}`);
    const dirName = `agy-lazy-v${version}-${target}`;
    const archiveName = `${dirName}.zip`;
    const stageRoot = path.join(tmpDir, "stage");
    const stageDir = path.join(stageRoot, dirName);
    await fsp.mkdir(stageDir, { recursive: true });
    await fsp.writeFile(path.join(stageDir, "agy-lazy.exe"), "offline-ps1-binary");

    const archivePath = path.join(tmpDir, archiveName);
    const tarBin =
      process.platform === "win32"
        ? path.join(
            process.env.SystemRoot || "C:\\Windows",
            "System32",
            "tar.exe",
          )
        : "tar";
    const tarRes = spawnSync(
      tarBin,
      ["-a", "-cf", archivePath, "-C", stageRoot, dirName],
      { encoding: "utf8" },
    );
    assert.equal(tarRes.status, 0, tarRes.stderr);

    const archiveBytes = await fsp.readFile(archivePath);
    const sumsPath = path.join(tmpDir, "SHA256SUMS");
    await fsp.writeFile(sumsPath, `${sha256Buffer(archiveBytes)}  ${archiveName}\n`);

    const installDir = path.join(tmpDir, "install-bin");
    const offlineRun = spawnSync(
      psExe,
      [
        "-NoProfile",
        "-NonInteractive",
        "-File",
        ps1Path,
        "-Version",
        version,
        "-InstallDir",
        installDir,
        "-ArchivePath",
        archivePath,
        "-Sha256SumsPath",
        sumsPath,
        "-NoPluginUpdate",
      ],
      { encoding: "utf8" },
    );
    assert.equal(offlineRun.status, 0, offlineRun.stderr || offlineRun.stdout);
    assert.equal(
      await fsp.readFile(path.join(installDir, "agy-lazy.exe"), "utf8"),
      "offline-ps1-binary",
    );
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("install.sh supports AGY_LAZY_BASE_URL HTTPS check, AGY_LAZY_ARCHIVE_PATH offline install, and aarch64 musl/gnu", async () => {
  const shPath = path.join(repoRoot, "wrappers", "shell", "install.sh");
  const shSrc = await fsp.readFile(shPath, "utf8");
  assert.match(shSrc, /AGY_LAZY_BASE_URL/);
  assert.match(shSrc, /AGY_LAZY_ARCHIVE_PATH/);
  assert.match(shSrc, /AGY_LAZY_SHA256SUMS_PATH/);
  assert.match(shSrc, /validate_https_url/);
  assert.match(shSrc, /Linux:aarch64\|Linux:arm64[\s\S]*gnu\) target="aarch64-unknown-linux-gnu"[\s\S]*musl\) target="aarch64-unknown-linux-musl"/);

  if (process.platform === "win32") {
    return;
  }

  // On POSIX, execute install.sh directly to verify HTTPS check, aarch64 musl/gnu, and offline install.
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-sh-offline-"));
  try {
    const badBase = spawnSync("sh", [shPath], {
      env: { ...process.env, AGY_LAZY_BASE_URL: "http://insecure.example.com" },
      encoding: "utf8",
    });
    assert.notEqual(badBase.status, 0);
    assert.match(badBase.stderr, /must use https:\/\//);

    const stubBin = path.join(tmpDir, "stub-bin");
    await fsp.mkdir(stubBin, { recursive: true });
    const unameStub = path.join(stubBin, "uname");
    await fsp.writeFile(
      unameStub,
      '#!/bin/sh\nif [ "$1" = "-s" ]; then echo Linux; elif [ "$1" = "-m" ]; then echo aarch64; fi\n',
    );
    await fsp.chmod(unameStub, 0o755);

    const version = "0.3.0";
    const dirName = `agy-lazy-v${version}-aarch64-unknown-linux-musl`;
    const archiveName = `${dirName}.tar.gz`;
    const stageRoot = path.join(tmpDir, "stage");
    const stageDir = path.join(stageRoot, dirName);
    await fsp.mkdir(stageDir, { recursive: true });
    await fsp.writeFile(path.join(stageDir, "agy-lazy"), "#!/bin/sh\necho ok\n");

    const archivePath = path.join(tmpDir, archiveName);
    const tarRes = spawnSync(
      "tar",
      ["-czf", archivePath, "-C", stageRoot, dirName],
      { encoding: "utf8" },
    );
    assert.equal(tarRes.status, 0, tarRes.stderr);

    const sumsPath = path.join(tmpDir, "SHA256SUMS");
    const archiveBytes = await fsp.readFile(archivePath);
    await fsp.writeFile(sumsPath, `${sha256Buffer(archiveBytes)}  ${archiveName}\n`);

    const installDir = path.join(tmpDir, "out-bin");
    const okRun = spawnSync("sh", [shPath], {
      env: {
        ...process.env,
        PATH: `${stubBin}:${process.env.PATH || ""}`,
        AGY_LAZY_VERSION: version,
        AGY_LAZY_LIBC: "musl",
        AGY_LAZY_INSTALL_DIR: installDir,
        AGY_LAZY_ARCHIVE_PATH: archivePath,
        AGY_LAZY_SHA256SUMS_PATH: sumsPath,
        AGY_LAZY_NO_PLUGIN_UPDATE: "1",
      },
      encoding: "utf8",
    });
    assert.equal(okRun.status, 0, okRun.stderr || okRun.stdout);
    assert.equal(
      await fsp.readFile(path.join(installDir, "agy-lazy"), "utf8"),
      "#!/bin/sh\necho ok\n",
    );
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

// ---- v1.0.1 Track 4 security & stability hardening regression tests ----

test("validateTarListing and buildZipInspectionScript reject traversal, symlinks, drive/ADS, backslashes, and control chars", () => {
  // Safe tar entries pass
  validateTarListing(
    "drwxr-xr-x 0/0 0 2026-01-01 00:00 agy-lazy-v1.0.0/\n-rwxr-xr-x 0/0 12 2026-01-01 00:00 agy-lazy-v1.0.0/agy-lazy\n",
    "agy-lazy-v1.0.0/\nagy-lazy-v1.0.0/agy-lazy\n",
  );
  // Forbidden entry types
  for (const line of [
    "lrwxrwxrwx 0/0 0 2026-01-01 00:00 foo -> /etc/passwd",
    "hrwxr-xr-x 0/0 0 2026-01-01 00:00 foo link to bar",
    "prw-r--r-- 0/0 0 2026-01-01 00:00 pipe",
    "brw-r--r-- 0/0 0 2026-01-01 00:00 dev",
  ]) {
    assert.throws(() => validateTarListing(line, "foo\n"), /forbidden/i);
  }
  // Unsafe paths
  for (const badPath of [
    "/etc/passwd",
    "C:/Windows/win.ini",
    "dir\\evil.exe",
    "../escape",
    "a/../../b",
    "bad\x07name",
    "bad\x7fname",
  ]) {
    assert.throws(
      () => validateTarListing("-rw-r--r-- 0/0 1 2026-01-01 00:00 x\n", `${badPath}\n`),
      /unsafe|control/i,
    );
  }

  const zipScript = buildZipInspectionScript("C:\\tmp\\a'b.zip");
  assert.match(zipScript, /ZipFile\]::OpenRead\('C:\\tmp\\a''b\.zip'\)/);
  assert.match(zipScript, /0xA000/);
  assert.match(zipScript, /0x400/);
  assert.match(zipScript, /\\x00-\\x1f\\x7f-\\x9f/);

  // No-arg form reads $env:AGY_LAZY_ZIP_PATH (zero string interpolation).
  const envZipScript = buildZipInspectionScript();
  assert.match(envZipScript, /ZipFile\]::OpenRead\(\$env:AGY_LAZY_ZIP_PATH\)/);

  // Embedded CR (not trailing CRLF) is rejected before stripping trailing \r.
  assert.throws(
    () => validateTarListing("-rw-r--r-- 0/0 1 2026-01-01 00:00 x\n", "a\rb\n"),
    /control/i,
  );

  // All 5 PowerShell single-quote delimiters (', U+2018..U+201B) are doubled.
  const curlyPayload = "a\u2019); Write-Output PWNED; #";
  const curlyScript = buildZipInspectionScript(curlyPayload);
  assert.match(
    curlyScript,
    /OpenRead\('a\u2019\u2019\); Write-Output PWNED; #'\)/,
  );
  const allQuotes = "a'\u2018\u2019\u201a\u201bz";
  const allQuotesScript = buildZipInspectionScript(allQuotes);
  assert.match(
    allQuotesScript,
    /OpenRead\('a''\u2018\u2018\u2019\u2019\u201a\u201a\u201b\u201bz'\)/,
  );
  if (process.platform === "win32") {
    const pwshCheck = spawnSync("pwsh", ["-NoProfile", "-Command", "$PSVersionTable.PSVersion.ToString()"], {
      encoding: "utf8",
    });
    if (pwshCheck.status === 0) {
      const exec = spawnSync(
        "pwsh",
        ["-NoProfile", "-NonInteractive", "-Command", curlyScript],
        { encoding: "utf8" },
      );
      assert.notEqual(exec.status, 0);
      assert.doesNotMatch(exec.stdout, /PWNED/);
      assert.match(exec.stderr, /Could not find file/i);
    }
  }
});

test("installStagedBinary writes .sha256 sidecar before renaming binary into place", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-sidecar-order-"));
  try {
    // 1) Fresh install: sidecar is pre-written before renameFn.
    const staged = path.join(tmpDir, "agy-lazy.tmp");
    const dest = path.join(tmpDir, "agy-lazy");
    await fsp.writeFile(staged, "new-binary");

    let sidecarExistedAtRename = false;
    let sidecarDigestAtRename = "";
    await installStagedBinary(staged, dest, {
      renameFn: async (src, dst) => {
        sidecarExistedAtRename = fs.existsSync(`${dst}.sha256`);
        sidecarDigestAtRename = sidecarExistedAtRename
          ? fs.readFileSync(`${dst}.sha256`, "utf8").trim()
          : "";
        await fsp.rename(src, dst);
      },
    });
    assert.equal(sidecarExistedAtRename, true);
    assert.equal(sidecarDigestAtRename, sha256Buffer(Buffer.from("new-binary")));

    // 2) Overwrite success: sidecar stays intact during rename, updates after.
    const oldDigest = sha256Buffer(Buffer.from("new-binary"));
    const stagedV2 = path.join(tmpDir, "agy-lazy-v2.tmp");
    await fsp.writeFile(stagedV2, "v2-binary");
    let digestDuringOverwrite = "";
    await installStagedBinary(stagedV2, dest, {
      renameFn: async (src, dst) => {
        digestDuringOverwrite = fs.readFileSync(`${dst}.sha256`, "utf8").trim();
        await fsp.rename(src, dst);
      },
    });
    assert.equal(digestDuringOverwrite, oldDigest);
    assert.equal(
      (await fsp.readFile(`${dest}.sha256`, "utf8")).trim(),
      sha256Buffer(Buffer.from("v2-binary")),
    );

    // 3) Overwrite failure (EBUSY with mismatched digest): prior sidecar preserved.
    const v2Digest = sha256Buffer(Buffer.from("v2-binary"));
    const stagedV3 = path.join(tmpDir, "agy-lazy-v3.tmp");
    await fsp.writeFile(stagedV3, "v3-binary");
    await assert.rejects(
      () =>
        installStagedBinary(stagedV3, dest, {
          renameFn: async () => {
            const err = new Error("busy");
            err.code = "EBUSY";
            throw err;
          },
        }),
      /busy/,
    );
    assert.equal((await fsp.readFile(`${dest}.sha256`, "utf8")).trim(), v2Digest);

    // 4) Overwrite failure when no prior sidecar existed: no orphan sidecar created.
    const noSidecarDest = path.join(tmpDir, "agy-lazy-nosidecar");
    await fsp.writeFile(noSidecarDest, "existing-bytes");
    const stagedV4 = path.join(tmpDir, "agy-lazy-v4.tmp");
    await fsp.writeFile(stagedV4, "other-bytes");
    await assert.rejects(
      () =>
        installStagedBinary(stagedV4, noSidecarDest, {
          renameFn: async () => {
            const err = new Error("cross-device");
            err.code = "EXDEV";
            throw err;
          },
        }),
      /cross-device/,
    );
    assert.equal(fs.existsSync(`${noSidecarDest}.sha256`), false);

    // 5) Overwrite failure must NOT clobber a concurrent writer's newly committed sidecar.
    const concurrentDigest = sha256Buffer(Buffer.from("concurrent-v5"));
    const stagedV5 = path.join(tmpDir, "agy-lazy-v5.tmp");
    await fsp.writeFile(stagedV5, "stale-v5-bytes");
    await assert.rejects(
      () =>
        installStagedBinary(stagedV5, dest, {
          renameFn: async () => {
            await fsp.writeFile(`${dest}.sha256`, `${concurrentDigest}\n`, "utf8");
            const err = new Error("busy");
            err.code = "EBUSY";
            throw err;
          },
        }),
      /busy/,
    );
    assert.equal(
      (await fsp.readFile(`${dest}.sha256`, "utf8")).trim(),
      concurrentDigest,
    );
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("runHmrSession omits inventoryPaths without TDZ ReferenceError", async () => {
  const result = await runHmrSession({
    args: ["serve"],
    resolveBinary: async () => {
      throw new Error("boom");
    },
    isShuttingDown: () => true,
  });
  assert.equal(result.action, "exit");
  assert.equal(result.code, 0);
});

test("download hardening enforces 120s timeout, 1 MiB SHA256SUMS cap, 256 MiB archive cap, and HTTP 429 Retry-After", async () => {
  assert.equal(DOWNLOAD_TIMEOUT_MS, 120_000);
  assert.equal(MAX_SHA256SUMS_BYTES, 1024 * 1024);
  assert.equal(MAX_ARCHIVE_BYTES, 256 * 1024 * 1024);
  assert.equal(parseRetryAfterMs("0"), 0);
  assert.equal(parseRetryAfterMs("2"), 2000);
  assert.equal(parseRetryAfterMs("9999"), 30_000);
  assert.equal(parseRetryAfterMs("invalid"), null);

  let attempts = 0;
  const res = await fetchHttpsWithManualRedirects("https://example.com/rl", {
    retryBaseDelayMs: 5,
    fetchImpl: async () => {
      attempts += 1;
      if (attempts === 1) {
        return {
          ok: false,
          status: 429,
          type: "basic",
          headers: new Headers({ "Retry-After": "0" }),
          body: { async cancel() {} },
        };
      }
      return {
        ok: true,
        status: 200,
        type: "basic",
        headers: new Headers(),
        text: async () => "ok",
      };
    },
  });
  assert.equal(res.status, 200);
  assert.equal(attempts, 2);

  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-dl-cap-"));
  try {
    const manifestPath = path.join(tmpDir, "plugin.json");
    await fsp.writeFile(manifestPath, JSON.stringify({ version: "1.0.0" }));
    const cacheEnv =
      process.platform === "win32"
        ? { LOCALAPPDATA: path.join(tmpDir, "local"), PATH: "" }
        : { XDG_CACHE_HOME: path.join(tmpDir, "xdg"), PATH: "" };
    const oversizedSums = "a".repeat(MAX_SHA256SUMS_BYTES + 10);
    await assert.rejects(
      () =>
        ensureBinary({
          env: cacheEnv,
          manifestCandidates: [manifestPath],
          fetchImpl: async (url) => {
            if (url.endsWith("SHA256SUMS")) {
              return new Response(oversizedSums, { status: 200 });
            }
            return new Response(new Uint8Array([1, 2, 3]), { status: 200 });
          },
        }),
      /exceeds .* bytes/i,
    );
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("runFixedLoader handles stdout and stdin EPIPE errors gracefully without uncaught crash", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-epipe-"));
  let h = null;
  let loaderPromise = null;
  try {
    const serverScript = path.join(tmpDir, "mock.mjs");
    fs.writeFileSync(serverScript, buildMockMcpServerSource({ version: "v1" }));
    h = createNdjsonHarness();
    loaderPromise = runFixedLoader({
      args: ["serve"],
      hmrModulePath: hmrPath,
      resolveBinary: async () => serverScript,
      spawnChild: (bin) =>
        spawn(process.execPath, [bin], { stdio: ["pipe", "pipe", "pipe"] }),
      stdin: h.stdin,
      stdout: h.stdout,
      stderr: h.stderr,
      pollIntervalMs: 0,
      inventoryPaths: [],
      manifestCandidates: [],
      env: {},
    });
    h.send({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
    await h.waitForMessage((m) => m.id === 1);
    const epipe = Object.assign(new Error("broken pipe"), { code: "EPIPE" });
    h.stdout.emit("error", epipe);
    assert.equal(await loaderPromise, 0);
  } finally {
    if (h) h.stdin.end();
    if (loaderPromise) await loaderPromise.catch(() => {});
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("HMR tracks failedWorkerFingerprint with backoff, skips spin, and swaps immediately on new fingerprint", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-hmr-backoff-"));
  try {
    const invPath = path.join(tmpDir, "inventory.json");
    await fsp.writeFile(invPath, JSON.stringify({ tag: "v1" }));
    const serverScript = path.join(tmpDir, "mock.mjs");
    await fsp.writeFile(serverScript, buildMockMcpServerSource({ version: "v1", inventoryPath: invPath }));

    let resolveCalls = 0;
    let shouldFail = true;
    const h = createNdjsonHarness();
    const loaderPromise = runFixedLoader({
      args: ["serve"],
      hmrModulePath: hmrPath,
      resolveBinary: async () => {
        resolveCalls += 1;
        if (resolveCalls >= 2 && shouldFail) {
          throw new Error("simulated transient failure");
        }
        return serverScript;
      },
      spawnChild: (bin) =>
        spawn(process.execPath, [bin], { stdio: ["pipe", "pipe", "pipe"] }),
      stdin: h.stdin,
      stdout: h.stdout,
      stderr: h.stderr,
      pollIntervalMs: 25,
      inventoryPaths: [invPath],
      manifestCandidates: [],
      env: {},
    });

    let loaderSettled = false;
    try {
      h.send({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
      await h.waitForMessage((m) => m.id === 1);
      h.send({ jsonrpc: "2.0", method: "notifications/initialized" });

      // Trigger broken update v2 -> rolls back once, then backs off (no 25ms spin).
      // Write and bump mtime synchronously so the poller cannot observe an intermediate mtime.
      fs.writeFileSync(invPath, JSON.stringify({ tag: "v2" }));
      bumpMtime(invPath, 3);
      await h.waitForStderr((s) => s.includes("HMR rollback"));
      const callsAfterRollback = resolveCalls;
      await new Promise((r) => setTimeout(r, 180));
      assert.equal(resolveCalls, callsAfterRollback, "must not spin on failedWorkerFingerprint");

      // New fingerprint v3 swaps immediately without waiting for backoff.
      shouldFail = false;
      fs.writeFileSync(invPath, JSON.stringify({ tag: "v3" }));
      bumpMtime(invPath, 6);
      await h.waitForStderr((s) => s.includes("hot-swapped MCP worker"));
      h.send({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "echo" } });
      const r2 = await h.waitForMessage((m) => m.id === 2);
      assert.equal(r2.result.invTag, "v3");

      h.stdin.end();
      const exitCode = await loaderPromise;
      loaderSettled = true;
      assert.equal(exitCode, 0);
    } finally {
      if (!loaderSettled) {
        h.stdin.end();
        await loaderPromise.catch(() => {});
      }
    }
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("HMR caps pendingQueue with -32000, forwards notifications/cancelled during drain, checks isShuttingDown before initial spawn, and uses USERPROFILE-first on win32", async () => {
  // USERPROFILE-first on Windows
  const winPaths = defaultInventoryPaths({
    cwd: "C:\\work",
    env: { USERPROFILE: "C:\\Users\\WinUser", HOME: "C:\\WrongHome" },
    platform: "win32",
  });
  assert.ok(winPaths[0].startsWith("C:\\Users\\WinUser"));

  // isShuttingDown() checked before spawning initialChild
  let spawned = 0;
  const earlyExit = await runHmrSession({
    args: ["serve"],
    resolveBinary: async () => {
      spawned += 1;
      return "never";
    },
    spawnChild: () => {
      spawned += 1;
      return null;
    },
    isShuttingDown: () => true,
    pollIntervalMs: 0,
    inventoryPaths: [],
    manifestCandidates: [],
    env: {},
  });
  assert.equal(earlyExit.action, "exit");
  assert.equal(spawned, 0);

  // pendingQueue cap + notifications/cancelled forwarding during drain
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-hmr-cancel-"));
  try {
    const cancelLog = path.join(tmpDir, "cancelled.json");
    const invPath = path.join(tmpDir, "inventory.json");
    await fsp.writeFile(invPath, JSON.stringify({ tag: "v1" }));
    const serverScript = path.join(tmpDir, "cancel-server.mjs");
    await fsp.writeFile(
      serverScript,
      [
        'import fs from "node:fs";',
        'import readline from "node:readline";',
        `const CANCEL_LOG = ${JSON.stringify(cancelLog)};`,
        `const INV_PATH = ${JSON.stringify(invPath)};`,
        'const INV_TAG = JSON.parse(fs.readFileSync(INV_PATH, "utf8")).tag;',
        'const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });',
        'rl.on("line", (line) => {',
        '  if (!line.trim()) return;',
        '  const msg = JSON.parse(line);',
        '  if (msg.method === "initialize") {',
        '    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { protocolVersion: "2025-03-26" } }) + "\\n");',
        '  } else if (msg.method === "tools/call" && msg.params?.name === "wait_cancel") {',
        '    setTimeout(() => process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { tag: INV_TAG, cancelled: false } }) + "\\n"), 2000);',
        '  } else if (msg.method === "notifications/cancelled") {',
        '    fs.writeFileSync(CANCEL_LOG, JSON.stringify(msg.params));',
        '    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.params.requestId, result: { tag: INV_TAG, cancelled: true } }) + "\\n");',
        '  } else if (msg.method === "tools/call") {',
        '    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { tag: INV_TAG } }) + "\\n");',
        '  }',
        '});',
        'process.stdin.on("end", () => process.exit(0));',
      ].join("\n"),
    );

    const h = createNdjsonHarness();
    const lineBusSubscribers = [];
    const lineBus = {
      subscribe(sub) {
        lineBusSubscribers.push(sub);
        return () => {};
      },
    };
    const sessionPromise = runHmrSession({
      args: ["serve"],
      resolveBinary: async () => serverScript,
      spawnChild: (bin) =>
        spawn(process.execPath, [bin], { stdio: ["pipe", "pipe", "pipe"] }),
      lineBus,
      stdout: h.stdout,
      stderr: h.stderr,
      pollIntervalMs: 25,
      drainTimeoutMs: 1500,
      maxPendingQueue: 1,
      inventoryPaths: [invPath],
      manifestCandidates: [],
      env: {},
    });

    try {
      while (lineBusSubscribers.length === 0) {
        await new Promise((r) => setTimeout(r, 10));
      }
      const push = (obj) => lineBusSubscribers[0].onLine(JSON.stringify(obj));

      push({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
      await h.waitForMessage((m) => m.id === 1);
      push({ jsonrpc: "2.0", method: "notifications/initialized" });
      // Start slow in-flight request 10
      push({ jsonrpc: "2.0", id: 10, method: "tools/call", params: { name: "wait_cancel" } });
      // Trigger swap -> enters draining
      fs.writeFileSync(invPath, JSON.stringify({ tag: "v2" }));
      bumpMtime(invPath, 3);
      await new Promise((r) => setTimeout(r, 80));

      // Queue 1 item (fits maxPendingQueue=1) and send a 2nd (rejected with -32000)
      push({ jsonrpc: "2.0", id: 11, method: "tools/call", params: { name: "echo" } });
      push({ jsonrpc: "2.0", id: 12, method: "tools/call", params: { name: "echo" } });
      const rejected = await h.waitForMessage((m) => m.id === 12);
      assert.equal(rejected.error.code, -32000);
      assert.match(rejected.error.message, /queue full/i);

      // Send notifications/cancelled for in-flight ID 10 -> forwarded to oldState directly
      push({ jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: 10 } });
      const cancelledReply = await h.waitForMessage((m) => m.id === 10);
      assert.equal(cancelledReply.result.cancelled, true);
      assert.equal(JSON.parse(fs.readFileSync(cancelLog, "utf8")).requestId, 10);

      // Swap completes and queued id 11 is served by v2
      const r11 = await h.waitForMessage((m) => m.id === 11);
      assert.equal(r11.result.tag, "v2");

      lineBusSubscribers[0].onEnd();
      assert.equal((await sessionPromise).action, "exit");
    } finally {
      if (lineBusSubscribers[0]) lineBusSubscribers[0].onEnd();
      await sessionPromise.catch(() => {});
    }
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("HMR snapshots targetFingerprint before spawnChild so mid-swap updates are not swallowed", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-hmr-snap-"));
  let h = null;
  let loaderPromise = null;
  try {
    const invPath = path.join(tmpDir, "inventory.json");
    fs.writeFileSync(invPath, JSON.stringify({ tag: "v1" }));
    const serverScript = path.join(tmpDir, "mock.mjs");
    fs.writeFileSync(serverScript, buildMockMcpServerSource({ version: "v1", inventoryPath: invPath }));

    let spawnCount = 0;
    h = createNdjsonHarness();
    loaderPromise = runFixedLoader({
      args: ["serve"],
      hmrModulePath: hmrPath,
      resolveBinary: async () => serverScript,
      spawnChild: (bin) => {
        spawnCount += 1;
        if (spawnCount === 2) {
          // Mutate inventory mid-swap (after targetFingerprint snapshot, before swap commits).
          fs.writeFileSync(invPath, JSON.stringify({ tag: "v3" }));
          bumpMtime(invPath, 10);
        }
        return spawn(process.execPath, [bin], { stdio: ["pipe", "pipe", "pipe"] });
      },
      stdin: h.stdin,
      stdout: h.stdout,
      stderr: h.stderr,
      pollIntervalMs: 30,
      inventoryPaths: [invPath],
      manifestCandidates: [],
      env: {},
    });

    h.send({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
    await h.waitForMessage((m) => m.id === 1);
    h.send({ jsonrpc: "2.0", method: "notifications/initialized" });

    // Trigger swap #1 (v1 -> v2); spawnChild #2 writes v3 mid-swap.
    fs.writeFileSync(invPath, JSON.stringify({ tag: "v2" }));
    bumpMtime(invPath, 3);

    // Wait until a 3rd child spawns (proving v3 was NOT swallowed).
    const deadline = Date.now() + 4000;
    while (spawnCount < 3 && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 20));
    }
    assert.ok(spawnCount >= 3, `expected follow-up swap for v3, got spawnCount=${spawnCount}`);

    h.send({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "echo" } });
    const r2 = await h.waitForMessage((m) => m.id === 2);
    assert.equal(r2.result.invTag, "v3");

    h.stdin.end();
    assert.equal(await loaderPromise, 0);
  } finally {
    if (h) h.stdin.end();
    if (loaderPromise) await loaderPromise.catch(() => {});
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("session-hook stream-hashes large binaries, surfaces skewNote in user_markdown, normalizes win32 paths, and prefers USERPROFILE", async () => {
  const {
    buildSessionStartOutput,
    detectVersionSkew,
    resolveBinaryPath,
    sha256FileSync,
  } = await import("../scripts/agy-lazy-session-hook.mjs");

  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-hook-v101-"));
  try {
    // 1. Stream-hash > 64 KiB file accurately
    const bigFile = path.join(tmpDir, "big.bin");
    const bigBuf = Buffer.alloc(150 * 1024, 0x5a);
    bigBuf[0] = 0x11;
    bigBuf[bigBuf.length - 1] = 0xee;
    await fsp.writeFile(bigFile, bigBuf);
    assert.equal(sha256FileSync(bigFile).toString("hex"), sha256Buffer(bigBuf));

    // 2. skewNote surfaced in metadata.user_markdown with strict ["injectSteps"]
    const out = buildSessionStartOutput(
      { has_drift: true, summary: "1 plugin" },
      { skewNote: "cached binary v0.9.0 differs from installed plugin v1.0.0" },
    );
    assert.deepEqual(Object.keys(out), ["injectSteps"]);
    const msg = out.injectSteps[0].systemMessage;
    assert.match(msg.systemMessage, /cached binary v0\.9\.0 differs from installed plugin v1\.0\.0/);
    assert.match(msg.metadata.user_markdown, /cached binary v0\.9\.0 differs from installed plugin v1\.0\.0/);

    // 3. detectVersionSkew normalizes Windows path casing
    const winSkew = detectVersionSkew(
      "c:\\users\\dev\\appdata\\local\\agy-lazy\\cache\\v0.9.0\\x86_64-pc-windows-msvc\\agy-lazy.exe",
      "1.0.0",
      {
        env: { LOCALAPPDATA: "C:\\Users\\Dev\\AppData\\Local" },
        platform: "win32",
        homeDir: "C:\\Users\\Dev",
      },
    );
    assert.match(winSkew, /v0\.9\.0.*v1\.0\.0/);

    // 4. resolveBinaryPath uses USERPROFILE before HOME on win32
    const winBin = path.join(tmpDir, "AppData", "Local", "Programs", "agy-lazy", "bin", "agy-lazy.exe");
    await fsp.mkdir(path.dirname(winBin), { recursive: true });
    await fsp.writeFile(winBin, "stub");
    if (process.platform === "win32") {
      const found = resolveBinaryPath(
        { USERPROFILE: tmpDir, HOME: path.join(tmpDir, "wrong-home"), PATH: "" },
        "win32",
      );
      assert.equal(found, winBin);
    }
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("install.ps1 and install.sh include v1.0.1 hardening guards", async () => {
  const ps1Path = path.join(repoRoot, "wrappers", "shell", "install.ps1");
  const shPath = path.join(repoRoot, "wrappers", "shell", "install.sh");
  const ps1Src = await fsp.readFile(ps1Path, "utf8");
  const shSrc = await fsp.readFile(shPath, "utf8");

  // install.ps1 checks
  assert.match(ps1Src, /\[System\.Net\.HttpWebRequest\]::Create/);
  assert.doesNotMatch(ps1Src, /\bInvoke-WebRequest\b/);
  assert.match(ps1Src, /AllowAutoRedirect\s*=\s*\$false/);
  assert.match(ps1Src, /ReadWriteTimeout/);
  assert.match(ps1Src, /Retry-After/);
  assert.match(ps1Src, /268435456/);
  assert.match(ps1Src, /1048576/);
  assert.match(ps1Src, /\$_\.Exception\.InnerException -is \[System\.Net\.WebException\]/);
  assert.match(ps1Src, /\$proxy\.Credentials = \[System\.Net\.NetworkCredential\]::new/);
  assert.match(ps1Src, /\$resp\.Dispose\(\)/);
  assert.match(ps1Src, /\$nextUri\.UserInfo/);
  assert.match(ps1Src, /TimeoutSec/);
  assert.match(ps1Src, /DoNotExpandEnvironmentNames/);
  assert.match(ps1Src, /RegistryValueKind\]::ExpandString/);
  assert.match(ps1Src, /SendMessageTimeout/);
  assert.match(ps1Src, /AgyLazy\.NativeMethods/);
  assert.match(ps1Src, /ZipFile\]::OpenRead/);
  assert.doesNotMatch(ps1Src, /\bExpand-Archive\b/);
  assert.doesNotMatch(ps1Src, /\bGet-FileHash\b/);
  assert.match(ps1Src, /ZipFile\]::ExtractToDirectory/);
  assert.match(ps1Src, /Resolve-OfflineFileSystemPath -LiteralPath \$ArchivePath/);
  assert.match(ps1Src, /Resolve-OfflineFileSystemPath -LiteralPath \$Sha256SumsPath/);
  assert.match(ps1Src, /ReparsePoint/);
  assert.match(ps1Src, /PROCESSOR_ARCHITEW6432/);
  assert.match(ps1Src, /\$tempDir = \$null\r?\ntry \{/);
  assert.match(ps1Src, /appliedBackups/);

  // install.sh checks
  assert.match(shSrc, /SAFE_HOME="\$\{HOME:-\}"/);
  assert.match(shSrc, /trap cleanup EXIT[\s\S]*mktemp -d/);
  assert.match(shSrc, /--retry 2/);
  assert.match(shSrc, /tar_verbose="\$\((?:LC_ALL=C )?tar -tvzf/);
  assert.match(shSrc, /tar_names="\$\((?:LC_ALL=C )?tar -tzf/);
  assert.match(shSrc, /LC_ALL=C awk/);
  assert.match(shSrc, /--no-same-owner/);
  assert.match(shSrc, /rollback_plugin/);
  assert.match(shSrc, /\[ ! -L "\$PLUGIN_DIR" \]/);
  assert.match(shSrc, /if \[ -L "\$dst_file" \]/);

  if (process.platform === "win32") {
    const psExe =
      spawnSync("pwsh", ["-NoProfile", "-Command", "$PSVersionTable.PSVersion.ToString()"], {
        encoding: "utf8",
      }).status === 0
        ? "pwsh"
        : "powershell.exe";
    const syntaxCheck = spawnSync(
      psExe,
      [
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        `$errs = $null; [System.Management.Automation.Language.Parser]::ParseFile('${ps1Path.replaceAll("'", "''")}', [ref]$null, [ref]$errs) | Out-Null; if ($errs.Count -gt 0) { throw ($errs | Out-String) }; Write-Output 'PARSE_OK'`,
      ],
      { encoding: "utf8" },
    );
    assert.equal(syntaxCheck.status, 0, syntaxCheck.stderr || syntaxCheck.stdout);
    assert.match(syntaxCheck.stdout, /PARSE_OK/);
  }
});

test("install.ps1 extracts relative offline archive via powershell.exe 5.1", async () => {
  if (process.platform !== "win32") {
    return;
  }
  const ps1Path = path.join(repoRoot, "wrappers", "shell", "install.ps1");
  const pluginJson = JSON.parse(
    await fsp.readFile(path.join(repoRoot, ".antigravity-plugin", "plugin.json"), "utf8"),
  );
  const version = pluginJson.version;
  const winTarget =
    process.arch === "arm64" ? "aarch64-pc-windows-msvc" : "x86_64-pc-windows-msvc";
  const dirName = `agy-lazy-v${version}-${winTarget}`;
  const archiveName = `${dirName}.zip`;
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-install-ps1-rel-"));
  try {
    const stageDir = path.join(tmpDir, "stage");
    const pkgDir = path.join(stageDir, dirName);
    const callerDir = path.join(tmpDir, "caller");
    const relDir = path.join(callerDir, "offline");
    const installDir = path.join(tmpDir, "install-bin");
    await fsp.mkdir(pkgDir, { recursive: true });
    await fsp.mkdir(relDir, { recursive: true });
    const expectedBytes = Buffer.from("stub-agy-lazy-binary-v1.1.3");
    await fsp.writeFile(path.join(pkgDir, "agy-lazy.exe"), expectedBytes);

    const archiveAbs = path.join(relDir, archiveName);
    const zipCreate = spawnSync(
      "powershell.exe",
      [
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "$ErrorActionPreference='Stop'; Add-Type -AssemblyName System.IO.Compression.FileSystem; [System.IO.Compression.ZipFile]::CreateFromDirectory($env:SRC, $env:DST)",
      ],
      { encoding: "utf8", env: { ...process.env, SRC: stageDir, DST: archiveAbs } },
    );
    assert.equal(zipCreate.status, 0, zipCreate.stderr || zipCreate.stdout);

    const archiveBytes = await fsp.readFile(archiveAbs);
    const digest = sha256Buffer(archiveBytes);
    await fsp.writeFile(path.join(relDir, "SHA256SUMS"), `${digest}  ${archiveName}\n`);

    // Launch powershell.exe with cwd=tmpDir, then Set-Location to callerDir so
    // [Environment]::CurrentDirectory != $PWD while passing relative paths.
    const psScript = [
      "$ErrorActionPreference = 'Stop'",
      "Set-Location -LiteralPath $env:CALLER_DIR",
      "& $env:PS1_PATH -Version $env:VER -ArchivePath $env:REL_ARCHIVE -Sha256SumsPath $env:REL_SUMS -InstallDir $env:INSTALL_DIR -NoPluginUpdate",
    ].join("; ");
    const testEnv = {
      ...process.env,
      CALLER_DIR: callerDir,
      PS1_PATH: ps1Path,
      VER: version,
      REL_ARCHIVE: `offline\\${archiveName}`,
      REL_SUMS: "offline\\SHA256SUMS",
      INSTALL_DIR: installDir,
    };
    const pwshModPath = spawnSync(
      "pwsh",
      ["-NoProfile", "-NonInteractive", "-Command", "$env:PSModulePath"],
      { encoding: "utf8" },
    );
    if (pwshModPath.status === 0 && pwshModPath.stdout.trim()) {
      testEnv.PSModulePath = pwshModPath.stdout.trim();
    }
    const run = spawnSync(
      "powershell.exe",
      ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", psScript],
      {
        cwd: tmpDir,
        encoding: "utf8",
        env: testEnv,
      },
    );
    assert.equal(run.status, 0, run.stderr || run.stdout);
    const installedBytes = await fsp.readFile(path.join(installDir, "agy-lazy.exe"));
    assert.deepEqual(installedBytes, expectedBytes);
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("HMR applies failedWorkerFingerprint backoff when candidate binary path differs from activeBinaryPath", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-hmr-diffbin-"));
  try {
    const invPath = path.join(tmpDir, "inventory.json");
    await fsp.writeFile(invPath, JSON.stringify({ tag: "v1" }));
    const activeScript = path.join(tmpDir, "active.mjs");
    const brokenCandidateScript = path.join(tmpDir, "candidate-broken.mjs");
    await fsp.writeFile(
      activeScript,
      buildMockMcpServerSource({ version: "v1", inventoryPath: invPath }),
    );
    await fsp.writeFile(
      brokenCandidateScript,
      "process.exit(1);\n",
    );

    let resolveCalls = 0;
    let useBroken = true;
    const h = createNdjsonHarness();
    const loaderPromise = runFixedLoader({
      args: ["serve"],
      hmrModulePath: hmrPath,
      resolveBinary: async () => {
        resolveCalls += 1;
        if (resolveCalls >= 2 && useBroken) {
          return brokenCandidateScript;
        }
        return activeScript;
      },
      spawnChild: (bin) =>
        spawn(process.execPath, [bin], { stdio: ["pipe", "pipe", "pipe"] }),
      stdin: h.stdin,
      stdout: h.stdout,
      stderr: h.stderr,
      pollIntervalMs: 25,
      inventoryPaths: [invPath],
      manifestCandidates: [],
      env: {},
    });

    let loaderSettled = false;
    try {
      h.send({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
      await h.waitForMessage((m) => m.id === 1);
      h.send({ jsonrpc: "2.0", method: "notifications/initialized" });

      // Trigger update v2 where resolveBinary() returns a DIFFERENT path that fails handshake.
      // Write and bump mtime synchronously so the poller cannot observe an intermediate mtime.
      fs.writeFileSync(invPath, JSON.stringify({ tag: "v2" }));
      bumpMtime(invPath, 3);
      await h.waitForStderr((s) => s.includes("HMR rollback"));
      const callsAfterRollback = resolveCalls;
      await new Promise((r) => setTimeout(r, 180));
      assert.equal(
        resolveCalls,
        callsAfterRollback,
        "must apply backoff even when candidate binary path differs from activeBinaryPath",
      );

      // Next update v3 recovers immediately.
      useBroken = false;
      fs.writeFileSync(invPath, JSON.stringify({ tag: "v3" }));
      bumpMtime(invPath, 6);
      await h.waitForStderr((s) => s.includes("hot-swapped MCP worker"));

      h.stdin.end();
      const exitCode = await loaderPromise;
      loaderSettled = true;
      assert.equal(exitCode, 0);
    } finally {
      if (!loaderSettled) {
        h.stdin.end();
        await loaderPromise.catch(() => {});
      }
    }
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("fetchHttpsWithManualRedirects fails closed immediately on credentialed URLs without retrying", async () => {
  let calls = 0;
  await assert.rejects(
    () =>
      fetchHttpsWithManualRedirects("https://user:pass@example.com/archive.tar.gz", {
        retryBaseDelayMs: 1,
        fetchImpl: async () => {
          calls += 1;
          return { ok: true, status: 200, type: "basic", headers: new Headers() };
        },
      }),
    /credentials/i,
  );
  assert.equal(calls, 0);

  let redirectCalls = 0;
  await assert.rejects(
    () =>
      fetchHttpsWithManualRedirects("https://example.com/start", {
        retryBaseDelayMs: 1,
        fetchImpl: async () => {
          redirectCalls += 1;
          return {
            ok: false,
            status: 302,
            type: "basic",
            headers: new Headers({ Location: "https://u:p@cdn.example.com/file" }),
            body: { async cancel() {} },
          };
        },
      }),
    /credentials/i,
  );
  assert.equal(redirectCalls, 1);
});

// ---- v1.1.2 Track 4 zero-bug sweep regression tests ----

test(
  "H1: install.ps1 Invoke-HttpsDownload uses HttpWebRequest and validates HTTPS/credentials/redirects in Windows PowerShell 5.1",
  { skip: process.platform !== "win32" },
  async () => {
    const ps1Path = path.join(repoRoot, "wrappers", "shell", "install.ps1");
    const ps1Src = await fsp.readFile(ps1Path, "utf8");
    assert.doesNotMatch(ps1Src, /\bInvoke-WebRequest\b/);

    const fnStart = ps1Src.indexOf("function Invoke-HttpsDownload {");
    const fnEnd = ps1Src.indexOf("$archiveFile = Join-Path $tempDir $archive", fnStart);
    assert.ok(fnStart !== -1 && fnEnd > fnStart, "Invoke-HttpsDownload not found in install.ps1");
    const fnBlock = ps1Src.slice(fnStart, fnEnd);

    const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-h1-ps51-"));
    try {
      const testScript = [
        '$ErrorActionPreference = "Stop"',
        "Set-StrictMode -Version Latest",
        '$Version = "1.1.3"',
        fnBlock,
        // Verify HttpWebRequest creation options work on PS 5.1 / .NET Framework
        '$req = [System.Net.HttpWebRequest]::Create("https://example.com/test.zip")',
        '$req.AllowAutoRedirect = $false',
        '$req.Timeout = 120000',
        '$req.ReadWriteTimeout = 120000',
        '$req.UserAgent = "agy-lazy-installer/$Version"',
        '$req.Proxy = [System.Net.WebProxy]::new("http://127.0.0.1:8888")',
        // Verify non-HTTPS refusal
        '$failedHttp = $false',
        'try { Invoke-HttpsDownload -Uri "http://insecure.example/a" -OutFile "' + path.join(tmpDir, "a").replaceAll("'", "''") + '" } catch { $failedHttp = ($_.Exception.Message -match "non-HTTPS") }',
        'if (-not $failedHttp) { throw "Expected non-HTTPS rejection" }',
        // Verify embedded credentials refusal
        '$failedCred = $false',
        'try { Invoke-HttpsDownload -Uri "https://user:pass@example.com/a" -OutFile "' + path.join(tmpDir, "b").replaceAll("'", "''") + '" } catch { $failedCred = ($_.Exception.Message -match "credentials") }',
        'if (-not $failedCred) { throw "Expected credentials rejection" }',
        // Verify file parse passes under PS 5.1
        `$errs = $null; [System.Management.Automation.Language.Parser]::ParseFile('${ps1Path.replaceAll("'", "''")}', [ref]$null, [ref]$errs) | Out-Null; if ($errs.Count -gt 0) { throw ($errs | Out-String) }`,
        'Write-Output "H1_PS51_OK"',
      ].join("\r\n");

      const run = spawnSync(
        "powershell.exe",
        ["-NoProfile", "-NonInteractive", "-Command", testScript],
        { encoding: "utf8" },
      );
      assert.equal(run.status, 0, run.stderr || run.stdout);
      assert.match(run.stdout, /H1_PS51_OK/);
    } finally {
      await fsp.rm(tmpDir, { recursive: true, force: true });
    }
  },
);

test("M16: slow tools/list probe timeout suppresses late synthetic probe response from client stdout", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-hmr-m16-"));
  let h = null;
  let loaderPromise = null;
  try {
    const invPath = path.join(tmpDir, "inventory.json");
    fs.writeFileSync(invPath, JSON.stringify({ tag: "v1" }));
    const serverScript = path.join(tmpDir, "slow-probe-server.mjs");
    fs.writeFileSync(
      serverScript,
      [
        'import fs from "node:fs";',
        'import readline from "node:readline";',
        `const INV_PATH = ${JSON.stringify(invPath)};`,
        'const INV_TAG = JSON.parse(fs.readFileSync(INV_PATH, "utf8")).tag;',
        'const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });',
        'rl.on("line", (line) => {',
        '  if (!line.trim()) return;',
        '  const msg = JSON.parse(line);',
        '  if (msg.method === "initialize") {',
        '    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { protocolVersion: "2025-03-26" } }) + "\\n");',
        '  } else if (msg.method === "tools/list") {',
        '    const reply = () => process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { tools: [{ name: "echo" }] } }) + "\\n");',
        '    if (String(msg.id).startsWith("__agy_lazy_hmr_probe_")) {',
        '      setTimeout(reply, 200);',
        '    } else {',
        '      reply();',
        '    }',
        '  } else if (msg.method === "tools/call") {',
        '    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { tag: INV_TAG } }) + "\\n");',
        '  }',
        '});',
        'process.stdin.on("end", () => process.exit(0));',
      ].join("\n"),
    );

    h = createNdjsonHarness();
    loaderPromise = runFixedLoader({
      args: ["serve"],
      hmrModulePath: hmrPath,
      resolveBinary: async () => serverScript,
      spawnChild: (bin) =>
        spawn(process.execPath, [bin], { stdio: ["pipe", "pipe", "pipe"] }),
      stdin: h.stdin,
      stdout: h.stdout,
      stderr: h.stderr,
      pollIntervalMs: 25,
      toolsListProbeTimeoutMs: 40,
      inventoryPaths: [invPath],
      manifestCandidates: [],
      env: {},
    });

    h.send({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
    await h.waitForMessage((m) => m.id === 1);
    h.send({ jsonrpc: "2.0", method: "notifications/initialized" });

    fs.writeFileSync(invPath, JSON.stringify({ tag: "v2" }));
    bumpMtime(invPath, 3);
    await h.waitForStderr((s) => s.includes("hot-swapped MCP worker (inventory)"));

    // Wait long enough for the delayed 200ms synthetic probe reply to arrive.
    await new Promise((r) => setTimeout(r, 280));
    h.send({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "echo" } });
    const r2 = await h.waitForMessage((m) => m.id === 2);
    assert.equal(r2.result.tag, "v2");

    assert.equal(
      h.messages.some((m) =>
        /^__agy_lazy_hmr_probe_[0-9a-f]+__$/.test(String(m.id ?? "")),
      ),
      false,
      "late synthetic tools/list probe response must never leak to client stdout",
    );

    h.stdin.end();
    assert.equal(await loaderPromise, 0);
  } finally {
    if (h) h.stdin.end();
    if (loaderPromise) await loaderPromise.catch(() => {});
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("M17: runFixedLoader forwards toolsListProbeTimeoutMs and default resolveBinary forwards env/platform/manifestCandidates", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-hmr-m17-"));
  let h = null;
  let loaderPromise = null;
  try {
    const capturePath = path.join(tmpDir, "capture.json");
    const fakeHmr = path.join(tmpDir, "capture-hmr.mjs");
    fs.writeFileSync(
      fakeHmr,
      [
        'import fs from "node:fs";',
        `const CAP = ${JSON.stringify(capturePath)};`,
        'export async function runHmrSession(opts) {',
        '  let resolveErr = null;',
        '  try { await opts.resolveBinary(); } catch (e) { resolveErr = String(e.message || e); }',
        '  fs.writeFileSync(CAP, JSON.stringify({ toolsListProbeTimeoutMs: opts.toolsListProbeTimeoutMs, resolveErr }));',
        '  return { action: "exit", code: 0 };',
        '}',
      ].join("\n"),
    );

    h = createNdjsonHarness();
    const missingManifest = path.join(tmpDir, "nonexistent-plugin.json");
    loaderPromise = runFixedLoader({
      args: ["serve"],
      hmrModulePath: fakeHmr,
      hmrAllowedDir: tmpDir,
      toolsListProbeTimeoutMs: 777,
      manifestCandidates: [missingManifest],
      env: { PATH: "" },
      platform: process.platform,
      stdin: h.stdin,
      stdout: h.stdout,
      stderr: h.stderr,
      pollIntervalMs: 0,
      inventoryPaths: [],
    });

    assert.equal(await loaderPromise, 0);
    const captured = JSON.parse(fs.readFileSync(capturePath, "utf8"));
    assert.equal(captured.toolsListProbeTimeoutMs, 777);
    assert.match(captured.resolveErr ?? "", new RegExp(missingManifest.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));

    // Static check that default resolveBinary forwards env, platform, and manifestCandidates.
    const mcpSrc = await fsp.readFile(launcherPath, "utf8");
    assert.match(mcpSrc, /ensureBinary\(\{\s*env,\s*platform,\s*manifestCandidates\s*\}\)/);
  } finally {
    if (h) h.stdin.end();
    if (loaderPromise) await loaderPromise.catch(() => {});
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("M18: already-exited child in createWorkerState marks retired synchronously, skips flushPendingQueue, and respawns", async () => {
  const deadStdinWrites = [];
  const deadChild = Object.assign(new PassThrough(), {
    exitCode: 1,
    signalCode: null,
    stdin: Object.assign(new PassThrough(), {
      write(chunk) {
        deadStdinWrites.push(chunk.toString("utf8"));
        return true;
      },
    }),
    stdout: new PassThrough(),
    kill() {},
  });
  const liveReceived = [];
  const liveChild = Object.assign(new PassThrough(), {
    exitCode: null,
    signalCode: null,
    stdin: Object.assign(new PassThrough(), {
      write(chunk) {
        liveReceived.push(chunk.toString("utf8"));
        return true;
      },
      end() {
        PassThrough.prototype.end.call(this);
        setImmediate(() => {
          if (liveChild.exitCode === null && liveChild.signalCode === null) {
            liveChild.exitCode = 0;
            liveChild.emit("exit", 0, null);
          }
        });
        return this;
      },
    }),
    stdout: new PassThrough(),
    kill() {
      this.exitCode = 0;
      this.emit("exit", 0, null);
    },
  });

  let spawned = 0;
  let endBus = null;
  const h = createNdjsonHarness();
  const sessionPromise = runHmrSession({
    args: ["serve"],
    resolveBinary: async () => "mock-bin",
    spawnChild: () => {
      spawned += 1;
      return spawned === 1 ? deadChild : liveChild;
    },
    lineBus: {
      subscribe(sub) {
        endBus = sub.onEnd;
        return () => {};
      },
    },
    stdout: h.stdout,
    stderr: h.stderr,
    pollIntervalMs: 0,
    inventoryPaths: [],
    manifestCandidates: [],
    env: {},
    state: {
      pendingQueue: [
        JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: {} }),
      ],
    },
  });

  try {
    const deadline = Date.now() + 2000;
    while (liveReceived.length === 0 && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 15));
    }
    assert.equal(deadStdinWrites.length, 0, "must not flush queued frames into an already-exited worker");
    assert.equal(spawned, 2, "must respawn a live worker after already-exited initial child");
    assert.equal(liveReceived.length, 1);
    assert.equal(JSON.parse(liveReceived[0]).id, 1);
    assert.equal(
      h.messages.filter((m) => m.method === "notifications/tools/list_changed").length,
      0,
    );
    endBus();
    assert.deepEqual(await sessionPromise, { action: "exit", code: 0 });
  } finally {
    if (endBus) endBus();
    await sessionPromise.catch(() => {});
  }
});

test("M19: writeLineSafe pauses source on backpressure, resumes on drain, respects canResume, and enforces cap", () => {
  const events = [];
  let allowResume = true;
  const source = {
    destroyed: false,
    pause() {
      events.push("pause");
    },
    resume() {
      events.push("resume");
    },
  };
  const slowStream = new PassThrough();
  slowStream.write = () => false;

  assert.equal(
    writeLineSafe(slowStream, '{"ok":1}', {
      source,
      canResume: () => allowResume,
    }),
    true,
  );
  assert.deepEqual(events, ["pause"]);
  slowStream.emit("drain");
  assert.deepEqual(events, ["pause", "resume"]);

  // When canResume returns false (e.g. detached/retired worker), do not resume source.
  allowResume = false;
  assert.equal(
    writeLineSafe(slowStream, '{"ok":2}', {
      source,
      canResume: () => allowResume,
    }),
    true,
  );
  slowStream.emit("drain");
  assert.deepEqual(events, ["pause", "resume", "pause"]);

  // Bounded cap refuses write when writableLength + payload exceeds maxQueuedBytes.
  let writeCalled = false;
  const cappedStream = new PassThrough();
  Object.defineProperty(cappedStream, "writableLength", { value: 100 });
  cappedStream.write = () => {
    writeCalled = true;
    return true;
  };
  assert.equal(
    writeLineSafe(cappedStream, "0123456789", {
      source,
      maxQueuedBytes: 50,
    }),
    false,
  );
  assert.equal(writeCalled, false);
});

test("Track4 R2: writeLineSafe allows single max-length 16 MiB line without deadlock when writableLength === 0", () => {
  assert.ok(MAX_BACKPRESSURE_QUEUE_BYTES >= MAX_NDJSON_LINE_BYTES + 1);
  let paused = false;
  let drainRegistered = false;
  let writtenBytes = 0;
  const source = {
    destroyed: false,
    pause() {
      paused = true;
    },
    resume() {
      paused = false;
    },
  };
  const stream = new PassThrough();
  const origOnce = stream.once.bind(stream);
  stream.once = (ev, fn) => {
    if (ev === "drain") {
      drainRegistered = true;
    }
    return origOnce(ev, fn);
  };
  stream.write = (chunk) => {
    writtenBytes += Buffer.byteLength(chunk, "utf8");
    return true;
  };

  // payloadBytes === MAX_NDJSON_LINE_BYTES + 1 (line + trailing '\n').
  const maxLine = "a".repeat(MAX_NDJSON_LINE_BYTES);
  const ok = writeLineSafe(stream, maxLine, { source });
  assert.equal(ok, true);
  assert.equal(writtenBytes, MAX_NDJSON_LINE_BYTES + 1);
  assert.equal(paused, false);
  assert.equal(drainRegistered, false);

  // Even with an explicit tight cap, a single line when writableLength === 0 must not deadlock.
  let tightPaused = false;
  let tightDrainRegistered = false;
  let tightWrittenBytes = 0;
  const tightSource = {
    destroyed: false,
    pause() {
      tightPaused = true;
    },
    resume() {
      tightPaused = false;
    },
  };
  const tightStream = new PassThrough();
  const origTightOnce = tightStream.once.bind(tightStream);
  tightStream.once = (ev, fn) => {
    if (ev === "drain") {
      tightDrainRegistered = true;
    }
    return origTightOnce(ev, fn);
  };
  tightStream.write = (chunk) => {
    tightWrittenBytes += Buffer.byteLength(chunk, "utf8");
    return true;
  };
  assert.equal(
    writeLineSafe(tightStream, maxLine, {
      source: tightSource,
      maxQueuedBytes: MAX_NDJSON_LINE_BYTES,
    }),
    true,
  );
  assert.equal(tightWrittenBytes, MAX_NDJSON_LINE_BYTES + 1);
  assert.equal(tightPaused, false);
  assert.equal(tightDrainRegistered, false);
});

test("Track4 R2: handleIncomingLine does not leak inFlightIds when writeLineSafe fails", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-hmr-inflight-"));
  const invPath = path.join(tmpDir, "inventory.json");
  await fsp.writeFile(invPath, JSON.stringify({ tag: "v1" }));
  const h = createNdjsonHarness();
  const lineBusSubscribers = [];
  const lineBus = {
    subscribe(sub) {
      lineBusSubscribers.push(sub);
      return () => {};
    },
  };
  let blocked = false;
  let fakeChild = null;
  let loaderPromise = null;
  try {
    loaderPromise = runHmrSession({
      args: ["serve"],
      resolveBinary: async () => "mock-bin",
      spawnChild: () => {
        const stdin = new PassThrough();
        Object.defineProperty(stdin, "writableLength", {
          get() {
            return blocked ? MAX_BACKPRESSURE_QUEUE_BYTES : 0;
          },
        });
        const origWrite = stdin.write.bind(stdin);
        const child = Object.assign(new PassThrough(), {
          exitCode: null,
          signalCode: null,
          stdin,
          stdout: new PassThrough(),
          stderr: new PassThrough(),
          kill() {
            this.exitCode = 0;
            this.emit("exit", 0, null);
          },
        });
        stdin.write = (chunk, ...rest) => {
          if (blocked) {
            throw new Error("should not write when backpressured");
          }
          const line = String(chunk).trim();
          const msg = JSON.parse(line);
          if (msg.method === "initialize") {
            queueMicrotask(() => {
              child.stdout.write(
                `${JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { capabilities: {} } })}\n`,
              );
            });
          } else if (msg.method === "tools/list") {
            queueMicrotask(() => {
              child.stdout.write(
                `${JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { tools: [] } })}\n`,
              );
            });
          }
          return origWrite(chunk, ...rest);
        };
        fakeChild = child;
        return child;
      },
      lineBus,
      stdout: h.stdout,
      stderr: h.stderr,
      pollIntervalMs: 0,
      inventoryPaths: [invPath],
      manifestCandidates: [],
      env: {},
    });

    while (lineBusSubscribers.length === 0) {
      await new Promise((r) => setTimeout(r, 5));
    }
    const push = (obj) => lineBusSubscribers[0].onLine(JSON.stringify(obj));

    push({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
    await h.waitForMessage((m) => m.id === 1);
    push({ jsonrpc: "2.0", method: "notifications/initialized" });

    blocked = true;
    push({ jsonrpc: "2.0", id: 99, method: "tools/list", params: {} });
    await h.waitForStderr((s) => s.includes("dropped outgoing frame"));

    // Also send a valid request that IS in-flight, crash the child, and verify ONLY id 100 gets -32000.
    blocked = false;
    const origWriteRef = fakeChild.stdin.write;
    fakeChild.stdin.write = (chunk) => {
      const msg = JSON.parse(String(chunk).trim());
      if (msg.id === 100) {
        return true; // keep in-flight without replying
      }
      return origWriteRef.call(fakeChild.stdin, chunk);
    };
    push({ jsonrpc: "2.0", id: 100, method: "tools/call", params: { name: "x" } });
    fakeChild.exitCode = 1;
    fakeChild.emit("exit", 1, null);
    await h.waitForMessage((m) => m.id === 100);
    await h.waitForStderr((s) => s.includes("respawning"));
    const leaked = h.messages.find((m) => m.id === 99);
    assert.equal(leaked, undefined, "dropped request id 99 must not leak into inFlightIds");
    assert.equal(h.messages.find((m) => m.id === 100)?.error?.code, -32000);

    lineBusSubscribers[0].onEnd();
    await loaderPromise;
  } finally {
    if (lineBusSubscribers[0]) {
      lineBusSubscribers[0].onEnd();
    }
    if (loaderPromise) {
      await loaderPromise.catch(() => {});
    }
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test(
  "Track4 R2: install.ps1 Invoke-HttpsDownload unwraps MethodInvocationException(WebException), retries 429/500, disposes error responses, and decodes proxy creds in PS 5.1",
  { skip: process.platform !== "win32" },
  async () => {
    const ps1Path = path.join(repoRoot, "wrappers", "shell", "install.ps1");
    const ps1Src = await fsp.readFile(ps1Path, "utf8");
    const fnStart = ps1Src.indexOf("function Invoke-HttpsDownload {");
    const fnEnd = ps1Src.indexOf("$archiveFile = Join-Path $tempDir $archive", fnStart);
    assert.ok(fnStart !== -1 && fnEnd > fnStart, "Invoke-HttpsDownload not found in install.ps1");
    const origFnBlock = ps1Src.slice(fnStart, fnEnd);
    assert.match(origFnBlock, /if \(\$parsed\.Scheme -ne "https"\)/);

    // Allow loopback http:// ONLY inside the in-memory PS 5.1 test harness copy.
    const loopbackFnBlock = origFnBlock.replace(
      'if ($parsed.Scheme -ne "https") {',
      'if ($parsed.Scheme -notin @("http", "https")) {',
    );

    const counts = new Map();
    const retry429Times = [];
    const seenProxyAuth = [];
    const server = http.createServer((req, res) => {
      const reqPath = req.url || "/";
      const n = (counts.get(reqPath) || 0) + 1;
      counts.set(reqPath, n);

      if (reqPath.includes("/proxy-test")) {
        const auth = req.headers["proxy-authorization"] || "";
        seenProxyAuth.push(auth);
        const expected = `Basic ${Buffer.from("user@name:p:ss", "utf8").toString("base64")}`;
        if (auth === expected) {
          res.writeHead(200, { "Content-Type": "text/plain" });
          res.end("ok-proxy");
        } else {
          res.writeHead(407, { "Proxy-Authenticate": 'Basic realm="test"' });
          res.end("proxy auth required");
        }
        return;
      }

      if (reqPath === "/404" || reqPath === "/401" || reqPath === "/403" || reqPath === "/407") {
        const code = Number(reqPath.slice(1));
        res.writeHead(code, { "Content-Type": "text/plain" });
        res.end(`err-${code}`);
        return;
      }
      if (reqPath === "/429") {
        retry429Times.push(Date.now());
        if (n === 1) {
          res.writeHead(429, { "Retry-After": "1", "Content-Type": "text/plain" });
          res.end("slow down");
        } else {
          res.writeHead(200, { "Content-Type": "text/plain" });
          res.end("ok-429");
        }
        return;
      }
      if (reqPath === "/500") {
        if (n === 1) {
          res.writeHead(500, { "Content-Type": "text/plain" });
          res.end("boom");
        } else {
          res.writeHead(200, { "Content-Type": "text/plain" });
          res.end("ok-500");
        }
        return;
      }
      res.writeHead(404);
      res.end("not found");
    });

    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address();
    const base = `http://127.0.0.1:${addr.port}`;
    const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-r2-ps51-"));
    try {
      const testScript = [
        '$ErrorActionPreference = "Stop"',
        "Set-StrictMode -Version Latest",
        '$Version = "1.1.3"',
        loopbackFnBlock,
        `$base = '${base}'`,
        `$tmp = '${tmpDir.replaceAll("'", "''")}'`,
        // 404/401/403/407 throw immediately without retrying, and error response is disposed in finally.
        'foreach ($code in @(404, 401, 403, 407)) {',
        '  $out = Join-Path $tmp "err-$code.bin"',
        '  $caught = $null',
        '  try { Invoke-HttpsDownload -Uri "$base/$code" -OutFile $out -MaxRetries 2 } catch { $caught = $_ }',
        '  if ($null -eq $caught) { throw "Expected HTTP $code to throw" }',
        '  $wex = if ($caught.Exception -is [System.Net.WebException]) { $caught.Exception } else { $caught.Exception.InnerException }',
        '  if ($null -eq $wex -or $null -eq $wex.Response) { throw "Expected WebException with Response for HTTP $code" }',
        '  $disposed = $false',
        '  try { $null = $wex.Response.GetResponseStream() } catch [System.ObjectDisposedException] { $disposed = $true } catch { if ($_.Exception.InnerException -is [System.ObjectDisposedException]) { $disposed = $true } }',
        '  if (-not $disposed) { throw "Expected error response for HTTP $code to be disposed" }',
        '}',
        // 429 honors Retry-After and succeeds on retry.
        '$out429 = Join-Path $tmp "ok-429.bin"',
        'Invoke-HttpsDownload -Uri "$base/429" -OutFile $out429 -MaxRetries 2',
        'if ([System.IO.File]::ReadAllText($out429) -ne "ok-429") { throw "Unexpected 429 body" }',
        // 500 retries with backoff and succeeds on retry.
        '$out500 = Join-Path $tmp "ok-500.bin"',
        'Invoke-HttpsDownload -Uri "$base/500" -OutFile $out500 -MaxRetries 2',
        'if ([System.IO.File]::ReadAllText($out500) -ne "ok-500") { throw "Unexpected 500 body" }',
        // URL-encoded proxy credentials are decoded and applied via NetworkCredential with a credential-free proxy URI.
        '$outProxy = Join-Path $tmp "ok-proxy.bin"',
        'Invoke-HttpsDownload -Uri "http://proxy-target.invalid/proxy-test" -OutFile $outProxy -ProxyUrl "http://user%40name:p%3Ass@127.0.0.1:' + String(addr.port) + '" -MaxRetries 1',
        'if ([System.IO.File]::ReadAllText($outProxy) -ne "ok-proxy") { throw "Unexpected proxy body" }',
        'Write-Output "R2_PS51_LOOPBACK_OK"',
      ].join("\r\n");

      const result = await new Promise((resolve) => {
        const child = spawn(
          "powershell.exe",
          ["-NoProfile", "-NonInteractive", "-Command", testScript],
          { stdio: ["ignore", "pipe", "pipe"] },
        );
        let stdout = "";
        let stderr = "";
        child.stdout.on("data", (d) => {
          stdout += d.toString("utf8");
        });
        child.stderr.on("data", (d) => {
          stderr += d.toString("utf8");
        });
        child.on("close", (code) => resolve({ code, stdout, stderr }));
      });

      assert.equal(result.code, 0, result.stderr || result.stdout);
      assert.match(result.stdout, /R2_PS51_LOOPBACK_OK/);
      assert.equal(counts.get("/404"), 1, "404 must not retry");
      assert.equal(counts.get("/401"), 1, "401 must not retry");
      assert.equal(counts.get("/403"), 1, "403 must not retry");
      assert.equal(counts.get("/407"), 1, "407 must not retry");
      assert.equal(counts.get("/429"), 2, "429 must retry once then succeed");
      assert.ok(
        retry429Times.length === 2 && retry429Times[1] - retry429Times[0] >= 800,
        `429 must honor Retry-After: 1 (got ${retry429Times[1] - retry429Times[0]}ms)`,
      );
      assert.equal(counts.get("/500"), 2, "500 must retry once then succeed");
      assert.ok(
        seenProxyAuth.includes(
          `Basic ${Buffer.from("user@name:p:ss", "utf8").toString("base64")}`,
        ),
        `expected decoded Proxy-Authorization header, got: ${JSON.stringify(seenProxyAuth)}`,
      );
    } finally {
      server.closeAllConnections?.();
      await new Promise((resolve) => server.close(resolve));
      await fsp.rm(tmpDir, { recursive: true, force: true });
    }
  },
);

test("M20 & L17: extractArchive clears outDir before PowerShell fallback and resolves full powershell.exe path", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-mcp-m20-"));
  try {
    const outDir = path.join(tmpDir, "extract");
    await fsp.mkdir(outDir, { recursive: true });
    await fsp.writeFile(path.join(outDir, "partial.txt"), "partial");
    const calls = [];
    const expectedPs = path.join(
      process.env.SystemRoot || "C:\\Windows",
      "System32",
      "WindowsPowerShell",
      "v1.0",
      "powershell.exe",
    );
    await extractArchive(
      path.join(tmpDir, "archive.zip"),
      outDir,
      { archiveExt: ".zip", isWindows: true },
      {
        runCommandFn: async (cmd, args) => {
          calls.push({
            cmd,
            args,
            partialExists: fs.existsSync(path.join(outDir, "partial.txt")),
            outDirExists: fs.existsSync(outDir),
          });
          if (cmd.toLowerCase().endsWith("tar.exe")) {
            throw new Error("simulated tar.exe failure");
          }
        },
      },
    );
    assert.equal(calls.length, 3);
    assert.equal(calls[0].cmd, expectedPs);
    assert.equal(calls[2].cmd, expectedPs);
    assert.equal(calls[2].partialExists, false);
    assert.equal(calls[2].outDirExists, true);
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("L18: installStagedBinary restoreSidecar keeps sidecar if binary appeared or digest changed", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-l18-"));
  try {
    // 1. Binary created concurrently before rename failure -> keep sidecar.
    const binA = path.join(tmpDir, "bin-a");
    const stagedA = path.join(tmpDir, "bin-a.tmp");
    await fsp.writeFile(stagedA, "writer-a");
    await assert.rejects(
      () =>
        installStagedBinary(stagedA, binA, {
          renameFn: async () => {
            await fsp.writeFile(binA, "winner-binary");
            throw Object.assign(new Error("rename failed"), { code: "EXDEV" });
          },
        }),
      /rename failed/,
    );
    assert.equal(fs.existsSync(`${binA}.sha256`), true);

    // 2. Sidecar overwritten concurrently before rename failure -> keep concurrent sidecar.
    const binB = path.join(tmpDir, "bin-b");
    const stagedB = path.join(tmpDir, "bin-b.tmp");
    const otherDigest = sha256Buffer(Buffer.from("other-writer"));
    await fsp.writeFile(stagedB, "writer-b");
    await assert.rejects(
      () =>
        installStagedBinary(stagedB, binB, {
          renameFn: async () => {
            await fsp.writeFile(`${binB}.sha256`, `${otherDigest}\n`, "utf8");
            throw Object.assign(new Error("rename failed"), { code: "EXDEV" });
          },
        }),
      /rename failed/,
    );
    assert.equal((await fsp.readFile(`${binB}.sha256`, "utf8")).trim(), otherDigest);
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("L19: execPassthrough gates signal forwarding on exitCode/signalCode instead of killed", async () => {
  for (const rel of ["scripts/agy-lazy-mcp.mjs", "wrappers/node/bin/agy-lazy.mjs"]) {
    const src = await fsp.readFile(path.join(repoRoot, rel), "utf8");
    assert.doesNotMatch(src, /if \(!child\.killed\)/, rel);
    assert.match(src, /child\.exitCode === null && child\.signalCode === null/, rel);
  }
});

test("L21: runHmrSession checks isShuttingDown before re-adopting state.activeChild or flushing pendingQueue", async () => {
  let killed = false;
  let flushed = 0;
  const fakeChild = Object.assign(new PassThrough(), {
    exitCode: null,
    signalCode: null,
    stdin: Object.assign(new PassThrough(), {
      write() {
        flushed += 1;
        return true;
      },
    }),
    stdout: new PassThrough(),
    kill() {
      killed = true;
      this.exitCode = 0;
      this.emit("exit", 0, null);
    },
  });
  const keepAlive = setTimeout(() => {}, 2000);
  try {
    const res = await runHmrSession({
      args: ["serve"],
      isShuttingDown: () => true,
      pollIntervalMs: 0,
      inventoryPaths: [],
      manifestCandidates: [],
      env: {},
      state: {
        activeChild: fakeChild,
        activeBinaryPath: "mock-bin",
        pendingQueue: [JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" })],
      },
    });
    assert.deepEqual(res, { action: "exit", code: 0 });
    assert.equal(flushed, 0);
    assert.equal(killed, true);
  } finally {
    clearTimeout(keepAlive);
  }
});

test("L22: session-hook gates Path fallback on win32, filters target triples to host OS/arch, and strips C1 controls", async () => {
  const {
    findCachedLauncherBinary,
    findOnPath: hookFindOnPath,
    sanitizeDetail,
  } = await import("../scripts/agy-lazy-session-hook.mjs");

  assert.equal(sanitizeDetail("hello\x80\x85\x9fworld"), "hello world");

  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-l22-"));
  try {
    // PATH vs Path fallback gated on win32
    const binDir = path.join(tmpDir, "bin");
    await fsp.mkdir(binDir, { recursive: true });
    const posixBin = path.join(binDir, "agy-lazy");
    await fsp.writeFile(posixBin, "#!/bin/sh\n");
    if (process.platform !== "win32") {
      await fsp.chmod(posixBin, 0o755);
    }
    assert.equal(hookFindOnPath("agy-lazy", { Path: binDir }, "linux"), null);

    // Filter foreign target triple out of findCachedLauncherBinary
    const cacheEnv = { LOCALAPPDATA: path.join(tmpDir, "local") };
    const cacheRoot = path.join(cacheEnv.LOCALAPPDATA, "agy-lazy", "cache");
    const wrongArchBin = path.join(
      cacheRoot,
      "v2.0.0",
      "aarch64-pc-windows-msvc",
      "agy-lazy.exe",
    );
    const rightArchBin = path.join(
      cacheRoot,
      "v1.0.0",
      "x86_64-pc-windows-msvc",
      "agy-lazy.exe",
    );
    for (const f of [wrongArchBin, rightArchBin]) {
      await fsp.mkdir(path.dirname(f), { recursive: true });
      await fsp.writeFile(f, "bin");
      await fsp.writeFile(`${f}.sha256`, `${sha256Buffer(Buffer.from("bin"))}\n`);
    }
    assert.equal(
      findCachedLauncherBinary(cacheEnv, "win32", tmpDir, { arch: "x64" }),
      rightArchBin,
    );
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});
