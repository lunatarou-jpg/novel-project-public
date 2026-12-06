#!/usr/bin/env node
// Download (once), verify and run betterleaks.
// Usage: node scripts/betterleaks.mjs <staged|history|dir> [extra betterleaks args...]
// No third-party dependencies: only node: built-in modules are used.

import { spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { createWriteStream, existsSync } from "node:fs";
import { mkdir, readFile, rename, rm } from "node:fs/promises";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import process from "node:process";

const VERSION = "1.9.0";

// SHA-256 from the official checksums.txt of betterleaks v1.9.0.
const CHECKSUMS = {
  "darwin_arm64.tar.gz": "83dd7eaab13d44a1e8e347a17064cdef153a1478db473276d41b38d55613d3f2",
  "darwin_x64.tar.gz": "68dfd83458d9e7f90663daa7a81c7f944083b170dae82e4f5f8d0581ed519ef1",
  "linux_arm64.tar.gz": "1d39116e0a58dc94574715e2aa12a2dbd5062f193eee3fec011fef6ba06bd13b",
  "linux_x64.tar.gz": "f8b185a39ffcece2a1ca82bf3a4e7435cd81963ffd16b7a9128daf75f35f6de7",
  "windows_arm64.zip": "3e5b9b6cdbfe8d486ae2dd2fa137473dc9ab42bf50317f051b73561121861816",
  "windows_x64.zip": "b765daec9fda475b031b5a5159798cbe4294a3f2a50683cbc0471226e376d3da",
};

const MODES = {
  staged: ["git", "--pre-commit", "--staged", "."],
  history: ["git", "."],
  dir: ["dir", "."],
};

const COMMON_FLAGS = ["--redact", "--no-banner"];
const TIMEOUT_MS = 60_000;
const MAX_REDIRECTS = 5;

function fail(message) {
  console.error(`[betterleaks] ${message}`);
  process.exit(2);
}

function platformKey() {
  const osName = { win32: "windows", linux: "linux", darwin: "darwin" }[process.platform];
  const arch = { x64: "x64", arm64: "arm64" }[process.arch];
  if (!osName || !arch) {
    fail(`unsupported platform: ${process.platform}/${process.arch}`);
  }
  const ext = osName === "windows" ? "zip" : "tar.gz";
  return `${osName}_${arch}.${ext}`;
}

function cacheDir() {
  const fromEnv = process.env.BETTERLEAKS_CACHE_DIR;
  if (fromEnv && fromEnv.trim() !== "") {
    return path.resolve(fromEnv);
  }
  return path.join(os.homedir(), ".cache", "betterleaks", VERSION);
}

function download(url, dest, redirectsLeft = MAX_REDIRECTS) {
  return new Promise((resolve, reject) => {
    const req = https.get(url, { headers: { "User-Agent": "betterleaks-runner" } }, (res) => {
      const { statusCode = 0, headers } = res;
      if (statusCode >= 300 && statusCode < 400 && headers.location) {
        res.resume();
        if (redirectsLeft <= 0) {
          reject(new Error("too many redirects"));
          return;
        }
        const next = new URL(headers.location, url);
        if (next.protocol !== "https:") {
          reject(new Error(`refusing non-https redirect: ${next.protocol}`));
          return;
        }
        download(next.href, dest, redirectsLeft - 1).then(resolve, reject);
        return;
      }
      if (statusCode !== 200) {
        res.resume();
        reject(new Error(`download failed: HTTP ${statusCode}`));
        return;
      }
      const out = createWriteStream(dest);
      res.pipe(out);
      out.on("finish", () => out.close(() => resolve()));
      out.on("error", reject);
      res.on("error", reject);
    });
    req.setTimeout(TIMEOUT_MS, () => {
      req.destroy(new Error(`timeout after ${TIMEOUT_MS} ms`));
    });
    req.on("error", reject);
  });
}

async function sha256(file) {
  return createHash("sha256")
    .update(await readFile(file))
    .digest("hex");
}

function tarCommand() {
  // Prefer the bsdtar shipped with Windows 10+ (handles .zip). GNU tar from
  // Git for Windows cannot extract zip files and may come first on PATH.
  if (process.platform === "win32") {
    const systemTar = path.join(process.env.SystemRoot ?? "C:\\Windows", "System32", "tar.exe");
    if (existsSync(systemTar)) {
      return systemTar;
    }
  }
  return "tar";
}

async function ensureBinary() {
  const dir = cacheDir();
  const exeName = process.platform === "win32" ? "betterleaks.exe" : "betterleaks";
  const exe = path.join(dir, exeName);
  if (existsSync(exe)) {
    return exe;
  }

  const key = platformKey();
  const expected = CHECKSUMS[key];
  const archiveName = `betterleaks_${VERSION}_${key}`;
  const url = `https://github.com/betterleaks/betterleaks/releases/download/v${VERSION}/${archiveName}`;

  await mkdir(dir, { recursive: true });
  const suffix = randomBytes(6).toString("hex");
  const archive = path.join(dir, `${archiveName}.${suffix}.partial`);
  const workDir = path.join(dir, `extract-${suffix}`);

  try {
    console.error(`[betterleaks] downloading ${url}`);
    await download(url, archive);

    const actual = await sha256(archive);
    if (actual !== expected) {
      throw new Error(`SHA-256 mismatch for ${archiveName}: expected ${expected}, got ${actual}`);
    }

    await mkdir(workDir, { recursive: true });
    const tar = spawnSync(tarCommand(), ["-xf", archive, "-C", workDir], { stdio: "inherit" });
    if (tar.error || tar.status !== 0) {
      throw new Error(`extract failed: ${tar.error?.message ?? `exit ${tar.status}`}`);
    }

    const extracted = path.join(workDir, exeName);
    if (!existsSync(extracted)) {
      throw new Error(`${exeName} not found in archive`);
    }
    if (!existsSync(exe)) {
      await rename(extracted, exe);
    }
  } finally {
    await rm(archive, { force: true });
    await rm(workDir, { recursive: true, force: true });
  }
  return exe;
}

async function main() {
  const [mode, ...extra] = process.argv.slice(2);
  if (!mode || !Object.hasOwn(MODES, mode)) {
    fail(`usage: node scripts/betterleaks.mjs <${Object.keys(MODES).join("|")}> [args...]`);
  }

  let exe;
  try {
    exe = await ensureBinary();
  } catch (error) {
    fail(error instanceof Error ? error.message : String(error));
  }

  const result = spawnSync(exe, [...MODES[mode], ...COMMON_FLAGS, ...extra], { stdio: "inherit" });
  if (result.error) {
    fail(`failed to run betterleaks: ${result.error.message}`);
  }
  process.exit(result.status ?? 1);
}

await main();
