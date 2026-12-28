import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import fsp from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  parseSha256Sums,
  sha256Buffer,
  verifyArchiveChecksum,
} from "../lib/checksum.mjs";
import {
  RELEASE_BASE_URL,
  buildReleaseAsset,
  resolveReleaseBaseUrl,
  resolveTarget,
} from "../lib/platform.mjs";
import {
  DOWNLOAD_TIMEOUT_MS,
  MAX_ARCHIVE_BYTES,
  MAX_SHA256SUMS_BYTES,
  buildZipInspectionScript,
  ensureBinary,
  extractArchive,
  fetchHttpsWithManualRedirects,
  installStagedBinary,
  isTrustedRegularStat,
  parseRetryAfterMs,
  validateTarListing,
} from "../bin/agy-lazy.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const nodeWrapperRoot = path.resolve(__dirname, "..");
const repoRoot = path.resolve(nodeWrapperRoot, "..", "..");
const binEntry = path.join(nodeWrapperRoot, "bin", "agy-lazy.mjs");

test("resolveTarget maps all 8 release targets accurately", () => {
  const cases = [
    {
      input: { platform: "linux", arch: "x64" },
      target: "x86_64-unknown-linux-musl",
      archiveExt: ".tar.gz",
      binaryName: "agy-lazy",
      isWindows: false,
    },
    {
      input: { platform: "linux", arch: "x64", libc: "gnu" },
      target: "x86_64-unknown-linux-gnu",
      archiveExt: ".tar.gz",
      binaryName: "agy-lazy",
      isWindows: false,
    },
    {
      input: { platform: "linux", arch: "arm64" },
      target: "aarch64-unknown-linux-gnu",
      archiveExt: ".tar.gz",
      binaryName: "agy-lazy",
      isWindows: false,
    },
    {
      input: { platform: "linux", arch: "arm64", libc: "gnu" },
      target: "aarch64-unknown-linux-gnu",
      archiveExt: ".tar.gz",
      binaryName: "agy-lazy",
      isWindows: false,
    },
    {
      input: { platform: "linux", arch: "arm64", libc: "musl" },
      target: "aarch64-unknown-linux-musl",
      archiveExt: ".tar.gz",
      binaryName: "agy-lazy",
      isWindows: false,
    },
    {
      input: { platform: "darwin", arch: "arm64" },
      target: "aarch64-apple-darwin",
      archiveExt: ".tar.gz",
      binaryName: "agy-lazy",
      isWindows: false,
    },
    {
      input: { platform: "darwin", arch: "x64" },
      target: "x86_64-apple-darwin",
      archiveExt: ".tar.gz",
      binaryName: "agy-lazy",
      isWindows: false,
    },
    {
      input: { platform: "win32", arch: "x64" },
      target: "x86_64-pc-windows-msvc",
      archiveExt: ".zip",
      binaryName: "agy-lazy.exe",
      isWindows: true,
    },
    {
      input: { platform: "win32", arch: "arm64" },
      target: "aarch64-pc-windows-msvc",
      archiveExt: ".zip",
      binaryName: "agy-lazy.exe",
      isWindows: true,
    },
  ];

  for (const c of cases) {
    assert.deepEqual(resolveTarget(c.input), {
      target: c.target,
      archiveExt: c.archiveExt,
      binaryName: c.binaryName,
      isWindows: c.isWindows,
    });
  }
});

test("resolveTarget fails closed on unsupported platforms or invalid libc", () => {
  assert.throws(
    () => resolveTarget({ platform: "freebsd", arch: "x64" }),
    /Unsupported platform\/arch/,
  );
  assert.throws(
    () => resolveTarget({ platform: "linux", arch: "ia32" }),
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

test("buildReleaseAsset matches release workflow naming and rejects invalid versions", () => {
  const win = resolveTarget({ platform: "win32", arch: "x64" });
  const asset = buildReleaseAsset("0.1.2", win);
  assert.equal(asset.tag, "v0.1.2");
  assert.equal(
    asset.archiveName,
    "agy-lazy-v0.1.2-x86_64-pc-windows-msvc.zip",
  );
  assert.equal(
    asset.archiveUrl,
    `${RELEASE_BASE_URL}/v0.1.2/agy-lazy-v0.1.2-x86_64-pc-windows-msvc.zip`,
  );
  assert.equal(asset.checksumsUrl, `${RELEASE_BASE_URL}/v0.1.2/SHA256SUMS`);

  assert.throws(() => buildReleaseAsset("v0.1.2", win), /Invalid agy-lazy version/);
  assert.throws(() => buildReleaseAsset("0.1.2-alpha.1", win), /Invalid agy-lazy version/);
});

test("parseSha256Sums parses valid lines and rejects malformed or conflicting entries", () => {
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
    () => parseSha256Sums("not-a-valid-line"),
    /Malformed SHA256SUMS entry/,
  );
  assert.throws(
    () =>
      parseSha256Sums(
        `${a}  foo.tar.gz\n${"c".repeat(64)}  foo.tar.gz\n`,
      ),
    /Conflicting SHA256SUMS entries/,
  );
});

test("verifyArchiveChecksum accepts matching digest and fails closed on mismatch or missing entry", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-lazy-sum-"));
  try {
    const archiveName = "agy-lazy-v0.1.2-x86_64-unknown-linux-musl.tar.gz";
    const archivePath = path.join(tmpDir, archiveName);
    const payload = Buffer.from("agy-lazy-test-archive-bytes");
    await fsp.writeFile(archivePath, payload);

    const validDigest = sha256Buffer(payload);
    const validSums = `${validDigest}  ${archiveName}\n`;
    const actual = await verifyArchiveChecksum(
      archivePath,
      archiveName,
      validSums,
    );
    assert.equal(actual, validDigest);

    const wrongSums = `${"0".repeat(64)}  ${archiveName}\n`;
    await assert.rejects(
      () => verifyArchiveChecksum(archivePath, archiveName, wrongSums),
      /SHA-256 verification failed/,
    );

    const missingSums = `${validDigest}  other-file.tar.gz\n`;
    await assert.rejects(
      () => verifyArchiveChecksum(archivePath, archiveName, missingSums),
      /does not contain an entry/,
    );
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("AGY_LAZY_BIN forwards stdio, argv, and exit code and fails closed when missing", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-lazy-bin-"));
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
      [binEntry, "--input-type=module", "-e", childCode, "--", "serve", "--check"],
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
      [binEntry, "--input-type=module", "-e", childCode, "--", "--fail"],
      {
        env: { ...process.env, AGY_LAZY_BIN: binOverride },
        input: "boom\n",
        encoding: "utf8",
      },
    );
    assert.equal(fail.status, 42);
    assert.equal(fail.stdout, "STDOUT:boom:--fail\n");
    assert.equal(fail.stderr, "STDERR:ok\n");

    const missing = spawnSync(process.execPath, [binEntry], {
      env: { ...process.env, AGY_LAZY_BIN: path.join(tmpDir, "missing-bin") },
      encoding: "utf8",
    });
    assert.equal(missing.status, 1);
    assert.match(missing.stderr, /does not exist/);

    const empty = spawnSync(process.execPath, [binEntry], {
      env: { ...process.env, AGY_LAZY_BIN: "   " },
      encoding: "utf8",
    });
    assert.equal(empty.status, 1);
    assert.match(empty.stderr, /empty/);
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("wrapper metadata enforces zero dependencies, plugin ID rule, and Cargo.toml version SSOT", () => {
  const cargoToml = fs.readFileSync(path.join(repoRoot, "Cargo.toml"), "utf8");
  const versionMatch = cargoToml.match(
    /\[workspace\.package\][\s\S]*?^version\s*=\s*"([^"]+)"/m,
  );
  assert.ok(versionMatch, "Missing [workspace.package].version in Cargo.toml");
  const workspaceVersion = versionMatch[1];

  const pkg = JSON.parse(
    fs.readFileSync(path.join(nodeWrapperRoot, "package.json"), "utf8"),
  );
  assert.equal(pkg.name, "@modootoday/agy-lazy");
  assert.equal(pkg.version, workspaceVersion);
  assert.equal(pkg.dependencies, undefined);

  const plugin = JSON.parse(
    fs.readFileSync(
      path.join(repoRoot, ".antigravity-plugin", "plugin.json"),
      "utf8",
    ),
  );
  assert.equal(plugin.name, "agy-lazy");
  assert.equal(plugin.version, workspaceVersion);
  assert.equal(plugin.name.startsWith("antigravity-"), false);
});

test("installStagedBinary handles normal rename, race-identical SHA-256, and race-mismatch fail-closed", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-wrapper-swap-"));
  try {
    // Normal rename
    const stagedOk = path.join(tmpDir, "ok.tmp");
    const targetOk = path.join(tmpDir, "ok.bin");
    await fsp.writeFile(stagedOk, "wrapper-fresh-bytes");
    assert.equal(await installStagedBinary(stagedOk, targetOk), targetOk);
    assert.equal(await fsp.readFile(targetOk, "utf8"), "wrapper-fresh-bytes");
    assert.equal(fs.existsSync(stagedOk), false);

    // Concurrent race with matching SHA-256
    const stagedMatch = path.join(tmpDir, "match.tmp");
    const targetMatch = path.join(tmpDir, "match.bin");
    await fsp.writeFile(stagedMatch, "same-payload");
    await fsp.writeFile(targetMatch, "same-payload");
    const epermErr = Object.assign(new Error("simulated EPERM"), {
      code: "EPERM",
    });
    assert.equal(
      await installStagedBinary(stagedMatch, targetMatch, {
        renameFn: async () => {
          throw epermErr;
        },
      }),
      targetMatch,
    );
    assert.equal(fs.existsSync(stagedMatch), false);

    // Concurrent race with mismatched SHA-256 fails closed
    const stagedDiff = path.join(tmpDir, "diff.tmp");
    const targetDiff = path.join(tmpDir, "diff.bin");
    await fsp.writeFile(stagedDiff, "expected-payload");
    await fsp.writeFile(targetDiff, "corrupt-payload");
    const ebusyErr = Object.assign(new Error("simulated EBUSY"), {
      code: "EBUSY",
    });
    await assert.rejects(
      () =>
        installStagedBinary(stagedDiff, targetDiff, {
          renameFn: async () => {
            throw ebusyErr;
          },
        }),
      /simulated EBUSY/,
    );
    assert.equal(fs.existsSync(stagedDiff), true);
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("wrapper ensureBinary rejects/re-downloads tampered cached binary and symlink cached binary", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-wrapper-cache-"));
  try {
    const pkg = JSON.parse(
      fs.readFileSync(path.join(nodeWrapperRoot, "package.json"), "utf8"),
    );
    const targetInfo = resolveTarget({
      platform: process.platform,
      arch: process.arch,
    });
    const asset = buildReleaseAsset(pkg.version, targetInfo);
    const stageDir = path.join(tmpDir, "stage");
    const innerDir = path.join(stageDir, asset.extractDirName);
    await fsp.mkdir(innerDir, { recursive: true });
    const payload = "wrapper-verified-binary";
    await fsp.writeFile(path.join(innerDir, targetInfo.binaryName), payload);

    const archivePath = path.join(tmpDir, asset.archiveName);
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
    let fetches = 0;
    const fetchImpl = async (url) => {
      fetches += 1;
      if (url === asset.checksumsUrl) {
        return new Response(sumsText, { status: 200 });
      }
      if (url === asset.archiveUrl) {
        return new Response(archiveBytes, { status: 200 });
      }
      return new Response("not found", { status: 404 });
    };

    const cacheEnv =
      process.platform === "win32"
        ? { LOCALAPPDATA: path.join(tmpDir, "local") }
        : { XDG_CACHE_HOME: path.join(tmpDir, "xdg") };
    const cacheBase =
      process.platform === "win32"
        ? path.join(cacheEnv.LOCALAPPDATA, "agy-lazy", "cache")
        : process.platform === "darwin"
          ? path.join(os.homedir(), "Library", "Caches", "agy-lazy")
          : path.join(cacheEnv.XDG_CACHE_HOME, "agy-lazy");
    const cachedBin = path.join(
      cacheBase,
      asset.tag,
      targetInfo.target,
      targetInfo.binaryName,
    );
    await fsp.mkdir(path.dirname(cachedBin), { recursive: true });
    await fsp.writeFile(cachedBin, "tampered-bytes");
    await fsp.writeFile(`${cachedBin}.sha256`, `${"b".repeat(64)}\n`);

    const resolved1 = await ensureBinary({
      env: cacheEnv,
      version: pkg.version,
      fetchImpl,
    });
    assert.equal(resolved1, cachedBin);
    assert.equal(fetches, 2);
    assert.equal(await fsp.readFile(cachedBin, "utf8"), payload);
    assert.equal(
      (await fsp.readFile(`${cachedBin}.sha256`, "utf8")).trim(),
      sha256Buffer(Buffer.from(payload)),
    );

    // Cache hit does not re-fetch
    const resolved2 = await ensureBinary({
      env: cacheEnv,
      version: pkg.version,
      fetchImpl,
    });
    assert.equal(resolved2, cachedBin);
    assert.equal(fetches, 2);

    // Symlink cached binary is removed without touching target & re-downloaded
    const targetFile = path.join(tmpDir, "target.bin");
    await fsp.writeFile(targetFile, "untouched");
    await fsp.rm(cachedBin, { force: true });
    let symlinkCreated = false;
    try {
      await fsp.symlink(targetFile, cachedBin);
      symlinkCreated = true;
    } catch (err) {
      if (err?.code !== "EPERM" && err?.code !== "ENOTSUP") {
        throw err;
      }
    }
    if (symlinkCreated) {
      const resolved3 = await ensureBinary({
        env: cacheEnv,
        version: pkg.version,
        fetchImpl,
      });
      assert.equal(resolved3, cachedBin);
      assert.equal(fetches, 4);
      assert.equal((await fsp.lstat(cachedBin)).isSymbolicLink(), false);
      assert.equal(await fsp.readFile(targetFile, "utf8"), "untouched");
    }
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("wrapper isTrustedRegularStat(stat, platform) checks 0o022 mode bits regardless of host OS", () => {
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

test("wrapper AGY_LAZY_BASE_URL accepts https:// and rejects http://, credentials, and fragments", async () => {
  const win = resolveTarget({ platform: "win32", arch: "arm64" });
  const asset = buildReleaseAsset("0.3.0", win, {
    env: { AGY_LAZY_BASE_URL: "https://cdn.example.com/agy/" },
  });
  assert.equal(
    asset.archiveUrl,
    "https://cdn.example.com/agy/v0.3.0/agy-lazy-v0.3.0-aarch64-pc-windows-msvc.zip",
  );

  for (const bad of [
    "http://cdn.example.com/agy",
    "https://user@cdn.example.com/agy",
    "https://cdn.example.com/agy#section",
  ]) {
    assert.throws(
      () => resolveReleaseBaseUrl({ env: { AGY_LAZY_BASE_URL: bad } }),
      /AGY_LAZY_BASE_URL/,
    );
  }

  let calls = 0;
  await assert.rejects(
    () =>
      ensureBinary({
        env: { AGY_LAZY_BASE_URL: "http://cdn.example.com/agy" },
        version: "0.3.0",
        fetchImpl: async () => {
          calls += 1;
          return new Response("ok", { status: 200 });
        },
      }),
    /AGY_LAZY_BASE_URL must use https:\/\//,
  );
  assert.equal(calls, 0);
});

test("wrapper fetchHttpsWithManualRedirects retries transient 503 -> 200", async () => {
  let attempts = 0;
  const res = await fetchHttpsWithManualRedirects("https://example.com/bin", {
    retryBaseDelayMs: 5,
    fetchImpl: async () => {
      attempts += 1;
      if (attempts < 3) {
        return {
          ok: false,
          status: 503,
          type: "basic",
          headers: new Headers(),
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
  assert.equal(await res.text(), "ok");
  assert.equal(attempts, 3);
});

test("wrapper installStagedBinary writes .sha256 sidecar before rename", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-wrapper-order-"));
  try {
    // 1) Fresh install: sidecar pre-written before renameFn.
    const staged = path.join(tmpDir, "agy-lazy.tmp");
    const dest = path.join(tmpDir, "agy-lazy");
    await fsp.writeFile(staged, "wrapper-bytes");
    let sidecarAtRename = false;
    await installStagedBinary(staged, dest, {
      renameFn: async (src, dst) => {
        sidecarAtRename = fs.existsSync(`${dst}.sha256`);
        await fsp.rename(src, dst);
      },
    });
    assert.equal(sidecarAtRename, true);
    const oldDigest = sha256Buffer(Buffer.from("wrapper-bytes"));
    assert.equal((await fsp.readFile(`${dest}.sha256`, "utf8")).trim(), oldDigest);

    // 2) Overwrite success: prior sidecar intact during rename, updated after.
    const stagedV2 = path.join(tmpDir, "agy-lazy-v2.tmp");
    await fsp.writeFile(stagedV2, "wrapper-v2");
    let digestDuringRename = "";
    await installStagedBinary(stagedV2, dest, {
      renameFn: async (src, dst) => {
        digestDuringRename = fs.readFileSync(`${dst}.sha256`, "utf8").trim();
        await fsp.rename(src, dst);
      },
    });
    assert.equal(digestDuringRename, oldDigest);
    const v2Digest = sha256Buffer(Buffer.from("wrapper-v2"));
    assert.equal((await fsp.readFile(`${dest}.sha256`, "utf8")).trim(), v2Digest);

    // 3) Overwrite failure (EBUSY with mismatched digest): prior sidecar preserved.
    const stagedV3 = path.join(tmpDir, "agy-lazy-v3.tmp");
    await fsp.writeFile(stagedV3, "wrapper-v3");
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

    // 4) Overwrite failure with no prior sidecar: no orphan sidecar created.
    const noSidecarDest = path.join(tmpDir, "agy-lazy-nosidecar");
    await fsp.writeFile(noSidecarDest, "existing");
    const stagedV4 = path.join(tmpDir, "agy-lazy-v4.tmp");
    await fsp.writeFile(stagedV4, "other");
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
    const concurrentDigest = sha256Buffer(Buffer.from("wrapper-concurrent-v5"));
    const stagedV5 = path.join(tmpDir, "agy-lazy-v5.tmp");
    await fsp.writeFile(stagedV5, "wrapper-stale-v5");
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

    // 6) L18: fresh install failure must NOT unlink sidecar if binary appeared or digest changed.
    const raceBinA = path.join(tmpDir, "wrapper-l18-a");
    const stagedA = path.join(tmpDir, "wrapper-l18-a.tmp");
    await fsp.writeFile(stagedA, "writer-a-bytes");
    await assert.rejects(
      () =>
        installStagedBinary(stagedA, raceBinA, {
          renameFn: async () => {
            await fsp.writeFile(raceBinA, "winner-bytes");
            throw Object.assign(new Error("boom"), { code: "EXDEV" });
          },
        }),
      /boom/,
    );
    assert.equal(fs.existsSync(`${raceBinA}.sha256`), true);

    const raceBinB = path.join(tmpDir, "wrapper-l18-b");
    const stagedB = path.join(tmpDir, "wrapper-l18-b.tmp");
    const otherDigest = sha256Buffer(Buffer.from("other-writer-b"));
    await fsp.writeFile(stagedB, "writer-b-bytes");
    await assert.rejects(
      () =>
        installStagedBinary(stagedB, raceBinB, {
          renameFn: async () => {
            await fsp.writeFile(`${raceBinB}.sha256`, `${otherDigest}\n`, "utf8");
            throw Object.assign(new Error("boom"), { code: "EXDEV" });
          },
        }),
      /boom/,
    );
    assert.equal(
      (await fsp.readFile(`${raceBinB}.sha256`, "utf8")).trim(),
      otherDigest,
    );
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("wrapper validates tar/zip listings and enforces download limits + 429 retry", async () => {
  validateTarListing("-rwxr-xr-x 0/0 1 2026-01-01 00:00 pkg/agy-lazy\n", "pkg/agy-lazy\n");
  assert.throws(
    () => validateTarListing("lrwxrwxrwx 0/0 0 2026-01-01 00:00 pkg/link -> /bin/sh\n", "pkg/link\n"),
    /forbidden/i,
  );
  assert.throws(
    () => validateTarListing("-rw-r--r-- 0/0 1 2026-01-01 00:00 x\n", "pkg\\..\\evil\n"),
    /unsafe/i,
  );
  assert.throws(
    () => validateTarListing("-rw-r--r-- 0/0 1 2026-01-01 00:00 x\n", "pkg/a\x07b\n"),
    /control/i,
  );
  const script = buildZipInspectionScript("C:\\tmp\\test.zip");
  assert.match(script, /ZipFile\]::OpenRead/);
  assert.match(script, /0xA000/);
  assert.match(script, /\\x00-\\x1f\\x7f-\\x9f/);
  assert.match(
    buildZipInspectionScript(),
    /ZipFile\]::OpenRead\(\$env:AGY_LAZY_ZIP_PATH\)/,
  );
  const curlyPayload = "a\u2019); Write-Output PWNED; #";
  const curlyScript = buildZipInspectionScript(curlyPayload);
  assert.match(
    curlyScript,
    /OpenRead\('a\u2019\u2019\); Write-Output PWNED; #'\)/,
  );
  assert.match(
    buildZipInspectionScript("a'\u2018\u2019\u201a\u201bz"),
    /OpenRead\('a''\u2018\u2018\u2019\u2019\u201a\u201a\u201b\u201bz'\)/,
  );
  assert.throws(
    () => validateTarListing("-rw-r--r-- 0/0 1 2026-01-01 00:00 x\n", "a\rb\n"),
    /control/i,
  );
  let credCalls = 0;
  await assert.rejects(
    () =>
      fetchHttpsWithManualRedirects("https://user:pass@example.com/file", {
        retryBaseDelayMs: 1,
        fetchImpl: async () => {
          credCalls += 1;
          return { ok: true, status: 200, type: "basic", headers: new Headers() };
        },
      }),
    /credentials/i,
  );
  assert.equal(credCalls, 0);

  assert.equal(DOWNLOAD_TIMEOUT_MS, 120_000);
  assert.equal(MAX_SHA256SUMS_BYTES, 1024 * 1024);
  assert.equal(MAX_ARCHIVE_BYTES, 256 * 1024 * 1024);
  assert.equal(parseRetryAfterMs("1"), 1000);
  assert.equal(parseRetryAfterMs("999"), 30_000);

  let attempts = 0;
  const res = await fetchHttpsWithManualRedirects("https://example.com/429", {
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
      return { ok: true, status: 200, type: "basic", headers: new Headers() };
    },
  });
  assert.equal(res.status, 200);
  assert.equal(attempts, 2);

  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-wrapper-cap-"));
  try {
    const cacheEnv =
      process.platform === "win32"
        ? { LOCALAPPDATA: path.join(tmpDir, "local") }
        : { XDG_CACHE_HOME: path.join(tmpDir, "xdg") };
    await assert.rejects(
      () =>
        ensureBinary({
          env: cacheEnv,
          version: "1.0.0",
          fetchImpl: async (url) => {
            if (url.endsWith("SHA256SUMS")) {
              return new Response("x".repeat(MAX_SHA256SUMS_BYTES + 1), { status: 200 });
            }
            return new Response(new Uint8Array([1]), { status: 200 });
          },
        }),
      /exceeds .* bytes/i,
    );
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("wrapper extractArchive clears outDir before PowerShell fallback and resolves full powershell.exe path", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "agy-wrapper-extract-"));
  try {
    const outDir = path.join(tmpDir, "out");
    await fsp.mkdir(outDir, { recursive: true });
    await fsp.writeFile(path.join(outDir, "partial.bin"), "stale");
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
          calls.push({ cmd, args, hadPartial: fs.existsSync(path.join(outDir, "partial.bin")), outDirExists: fs.existsSync(outDir) });
          if (cmd.toLowerCase().endsWith("tar.exe")) {
            throw new Error("tar.exe failed");
          }
        },
      },
    );
    assert.equal(calls.length, 3);
    assert.equal(calls[0].cmd, expectedPs);
    assert.equal(calls[2].cmd, expectedPs);
    assert.equal(calls[2].hadPartial, false);
    assert.equal(calls[2].outDirExists, true);
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});
