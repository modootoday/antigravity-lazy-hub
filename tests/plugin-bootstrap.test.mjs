import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import fsp from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  RELEASE_BASE_URL,
  binaryMatchesVersion,
  buildReleaseAsset,
  findOnPath,
  getCacheDir,
  installStagedBinary,
  parseSha256Sums,
  releasePluginRootCwd,
  resolveTarget,
  sha256Buffer,
  verifyArchiveChecksum,
} from "../scripts/agy-lazy-mcp.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");
const pluginRoot = repoRoot;
const launcherPath = path.join(pluginRoot, "scripts", "agy-lazy-mcp.mjs");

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
  assert.equal(plugin.version, "0.1.0-rc.4");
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

test("agy-lazy-mcp.mjs imports only Node.js built-in modules", () => {
  const source = fs.readFileSync(launcherPath, "utf8");
  const specifiers = [...source.matchAll(/\bfrom\s+["']([^"']+)["']/g)].map(
    (m) => m[1],
  );
  assert.ok(specifiers.length > 0);
  for (const spec of specifiers) {
    assert.ok(
      spec.startsWith("node:"),
      `Disallowed non-builtin import "${spec}" in agy-lazy-mcp.mjs`,
    );
  }
});

test("AGY_LAZY_BIN forwards stdio, argv, and exit code and fails closed when missing or empty", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-plugin-bin-"));
  try {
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
        env: { ...process.env, AGY_LAZY_BIN: process.execPath },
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
        env: { ...process.env, AGY_LAZY_BIN: process.execPath },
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
      `${a}  agy-lazy-v0.1.0-rc.4-x86_64-unknown-linux-musl.tar.gz`,
      `${b} *agy-lazy-v0.1.0-rc.4-x86_64-pc-windows-msvc.zip`,
    ].join("\n"),
  );
  assert.equal(
    parsed.get("agy-lazy-v0.1.0-rc.4-x86_64-unknown-linux-musl.tar.gz"),
    a,
  );
  assert.equal(
    parsed.get("agy-lazy-v0.1.0-rc.4-x86_64-pc-windows-msvc.zip"),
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
      "agy-lazy-v0.1.0-rc.4-x86_64-unknown-linux-musl.tar.gz";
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

test("resolveTarget maps all 6 release targets and rejects unsupported platforms (win32/arm64)", () => {
  const cases = [
    { input: { platform: "linux", arch: "x64" }, target: "x86_64-unknown-linux-musl", ext: ".tar.gz", bin: "agy-lazy" },
    { input: { platform: "linux", arch: "x64", libc: "gnu" }, target: "x86_64-unknown-linux-gnu", ext: ".tar.gz", bin: "agy-lazy" },
    { input: { platform: "linux", arch: "arm64" }, target: "aarch64-unknown-linux-gnu", ext: ".tar.gz", bin: "agy-lazy" },
    { input: { platform: "darwin", arch: "arm64" }, target: "aarch64-apple-darwin", ext: ".tar.gz", bin: "agy-lazy" },
    { input: { platform: "darwin", arch: "x64" }, target: "x86_64-apple-darwin", ext: ".tar.gz", bin: "agy-lazy" },
    { input: { platform: "win32", arch: "x64" }, target: "x86_64-pc-windows-msvc", ext: ".zip", bin: "agy-lazy.exe" },
  ];

  for (const c of cases) {
    const resolved = resolveTarget(c.input);
    assert.equal(resolved.target, c.target);
    assert.equal(resolved.archiveExt, c.ext);
    assert.equal(resolved.binaryName, c.bin);
  }

  assert.throws(
    () => resolveTarget({ platform: "win32", arch: "arm64" }),
    /Unsupported platform\/arch "win32\/arm64"/,
  );
  assert.throws(
    () => resolveTarget({ platform: "freebsd", arch: "x64" }),
    /Unsupported platform\/arch/,
  );
  assert.throws(
    () => resolveTarget({ platform: "linux", arch: "x64", libc: "uclibc" }),
    /Unsupported Linux x64 libc/,
  );
});

test("buildReleaseAsset and getCacheDir match release workflow naming", () => {
  const win = resolveTarget({ platform: "win32", arch: "x64" });
  const asset = buildReleaseAsset("0.1.0-rc.4", win);
  assert.equal(asset.tag, "v0.1.0-rc.4");
  assert.equal(
    asset.archiveUrl,
    `${RELEASE_BASE_URL}/v0.1.0-rc.4/agy-lazy-v0.1.0-rc.4-x86_64-pc-windows-msvc.zip`,
  );
  assert.equal(asset.checksumsUrl, `${RELEASE_BASE_URL}/v0.1.0-rc.4/SHA256SUMS`);
  assert.throws(
    () => buildReleaseAsset("v0.1.0-rc.4", win),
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
      binaryMatchesVersion("/fake/agy-lazy", "0.1.0-rc.4", {
        spawnSyncFn: () => ({ status: 0, stdout: "agy-lazy 0.1.0-rc.4\n" }),
      }),
      true,
    );
    assert.equal(
      binaryMatchesVersion("/fake/agy-lazy", "0.1.0-rc.4", {
        spawnSyncFn: () => ({ status: 0, stdout: "agy-lazy 0.1.0-rc.3\n" }),
      }),
      false,
    );
    assert.equal(
      binaryMatchesVersion("/fake/agy-lazy", "0.1.0-rc.4", {
        spawnSyncFn: () => ({ status: 0, stdout: "agy-lazy 0.1.0-rc.4-extra\n" }),
      }),
      false,
    );
    assert.equal(
      binaryMatchesVersion("/fake/agy-lazy", "0.1.0-rc.4", {
        spawnSyncFn: () => ({ status: 1, stdout: "agy-lazy 0.1.0-rc.4\n" }),
      }),
      false,
    );

    if (process.platform !== "win32") {
      const okScript = path.join(tmpDir, "agy-lazy-ok.sh");
      const wrongScript = path.join(tmpDir, "agy-lazy-wrong.sh");
      await fsp.writeFile(okScript, "#!/bin/sh\necho 'agy-lazy 0.1.0-rc.4'\n");
      await fsp.writeFile(wrongScript, "#!/bin/sh\necho 'agy-lazy 0.1.0-rc.3'\n");
      await fsp.chmod(okScript, 0o755);
      await fsp.chmod(wrongScript, 0o755);
      assert.equal(binaryMatchesVersion(okScript, "0.1.0-rc.4"), true);
      assert.equal(binaryMatchesVersion(wrongScript, "0.1.0-rc.4"), false);
    }

    assert.equal(binaryMatchesVersion(process.execPath, "0.1.0-rc.4"), false);
    assert.equal(
      binaryMatchesVersion(path.join(tmpDir, "missing-binary"), "0.1.0-rc.4"),
      false,
    );
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("installStagedBinary handles normal rename, lock races with SHA-256 verification, and fail-closed errors", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-plugin-swap-"));
  try {
    // Normal rename
    const stagedOk = path.join(tmpDir, "ok.tmp");
    const targetOk = path.join(tmpDir, "ok.bin");
    await fsp.writeFile(stagedOk, "fresh-binary-bytes");
    const okResult = await installStagedBinary(stagedOk, targetOk);
    assert.equal(okResult, targetOk);
    assert.equal(await fsp.readFile(targetOk, "utf8"), "fresh-binary-bytes");
    assert.equal(fs.existsSync(stagedOk), false);

    // Simulated lock codes with identical existing file succeed and clean staged file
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
        '$Version = "0.1.0-rc.4"',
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
      assert.match(run.stdout, /Installed agy-lazy 0\.1\.0-rc\.4/);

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
