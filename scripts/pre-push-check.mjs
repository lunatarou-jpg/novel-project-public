#!/usr/bin/env node
// Pre-push verification. The push is allowed only when every check passes.
//
// Checks (run against the commits that are about to be pushed, not the working tree,
// except lint which runs on the working tree like CI does):
//   1. personal information in the lines added by those commits
//   2. author / committer e-mail addresses of those commits (must be GitHub noreply)
//   3. secrets in those commits (betterleaks)
//   4. lint (only when package.json exists)
//
// Wired up by lefthook (pre-push) or by .githooks/pre-push. Git passes the ref
// updates on stdin and the remote name as the first argument.
// Matched values are never printed.
//
// Usage (manual dry run): node scripts/pre-push-check.mjs [remote]
// Exit code: 0 = push allowed, 1 = push blocked.

import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import process from "node:process";

const ZERO_SHA = /^0+$/;
const remote = process.argv[2] && !process.argv[2].startsWith("-") ? process.argv[2] : "origin";

function log(message) {
  console.error(`[pre-push] ${message}`);
}

function run(label, command, args, options = {}) {
  log(`${label} ...`);
  const result = spawnSync(command, args, { stdio: "inherit", ...options });
  if (result.error || result.status !== 0) {
    log(`NG: ${label}`);
    return false;
  }
  log(`OK: ${label}`);
  return true;
}

function commitExists(sha) {
  return spawnSync("git", ["cat-file", "-e", `${sha}^{commit}`], { stdio: "ignore" }).status === 0;
}

/** Ranges of commits that this push would publish, as git rev-list argument lists. */
function pushedRanges() {
  // Manual run from a terminal: check what is not on any remote yet.
  if (process.stdin.isTTY) return [["HEAD", "--not", `--remotes=${remote}`]];

  let input = "";
  try {
    input = readFileSync(0, "utf8");
  } catch {
    return [];
  }
  const ranges = [];
  for (const line of input.split(/\r?\n/)) {
    const parts = line.trim().split(/\s+/);
    if (parts.length < 4) continue;
    const localSha = parts[1];
    const remoteSha = parts[3];
    if (ZERO_SHA.test(localSha)) continue; // deleting a remote ref: nothing is published
    if (ZERO_SHA.test(remoteSha) || !commitExists(remoteSha)) {
      // New branch (or unknown remote state): everything not already on the remote.
      ranges.push([localSha, "--not", `--remotes=${remote}`]);
    } else {
      ranges.push([`${remoteSha}..${localSha}`]);
    }
  }
  return ranges;
}

function main() {
  const ranges = pushedRanges();
  if (ranges.length === 0) {
    log("公開されるコミットがないため、検査をスキップします。");
    return 0;
  }

  let ok = true;
  for (const range of ranges) {
    ok =
      run("個人情報の検査（pushするコミットの追加行）", process.execPath, [
        "scripts/check-personal-info.mjs",
        "--range",
        ...range,
      ]) && ok;
    ok =
      run("コミットの作成者・コミッターのメールアドレス（noreplyか）", process.execPath, [
        "scripts/check-personal-info.mjs",
        "--identities",
        ...range,
      ]) && ok;
    ok =
      run("秘密情報の検査（betterleaks、pushするコミット）", process.execPath, [
        "scripts/betterleaks.mjs",
        "history",
        "--log-opts",
        range.join(" "),
      ]) && ok;
  }

  if (existsSync("package.json")) {
    ok = run("lint", "pnpm", ["run", "lint"], { shell: true }) && ok;
  }

  if (!ok) {
    log("検査に失敗したため、pushを中止しました。指摘を修正して、コミットし直してください。");
    log("（--no-verify でフックを回避しないでください。）");
    return 1;
  }
  log("すべての検査に合格しました。pushを続行します。");
  return 0;
}

process.exitCode = main();
