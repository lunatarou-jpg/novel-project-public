#!/usr/bin/env node
// Scan for personal information that should not be committed:
//   - OS user home paths that contain a real user name (Windows / macOS / Linux)
//   - e-mail addresses (except GitHub noreply and reserved example domains)
//   - Japanese phone numbers
//   - literal strings listed in the PRIVACY_DENYLIST environment variable
//     (comma or newline separated; keep the real values in a CI secret, not in the repo)
//
// Matched values are NOT printed (CI logs of public repositories are public).
// Only the file, line number and the kind of finding are reported.
//
// Add "privacy-check:allow" to a line to exempt it.
//
// Usage:
//   node scripts/check-personal-info.mjs [root-dir]
//       Scan every text file under root-dir (default: current directory).
//   node scripts/check-personal-info.mjs --range <git-rev-list-args...>
//       Scan only the lines ADDED by the given commits (used by pre-push), e.g.
//       --range origin/main..HEAD   or   --range HEAD --not --remotes=origin
// Exit code: 0 = clean, 1 = findings, 2 = usage / read error.

import { spawnSync } from "node:child_process";
import { readdir, readFile } from "node:fs/promises";
import path from "node:path";
import process from "node:process";

const SKIP_DIRS = new Set([".git", "node_modules", ".cache", ".pnpm-store"]);
const SKIP_FILES = new Set(["pnpm-lock.yaml"]);
const BINARY_EXT = new Set([
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".ico",
  ".zip",
  ".gz",
  ".pdf",
  ".woff",
  ".woff2",
]);
const ALLOW_MARKER = "privacy-check:allow";

// Placeholders that are fine in documentation: <name>, $HOME, %USERNAME%, username, user, xxx, ...
const PLACEHOLDER = String.raw`(?!<|\$|%|\{|\.\.\.|xxx|your|username|user\b|name\b|runner\b|Public\b|Default\b)`;

const RULES = [
  {
    kind: "Windowsのユーザーフォルダーパス",
    re: new RegExp(String.raw`[A-Za-z]:[\\/]+Users[\\/]+${PLACEHOLDER}[^\\/\s\x60'")]+`, "i"),
  },
  {
    kind: "macOSのユーザーフォルダーパス",
    re: new RegExp(String.raw`(?:^|[\s\x60'"(=:])/Users/${PLACEHOLDER}[^/\s\x60'")]+`),
  },
  {
    kind: "Linuxのユーザーフォルダーパス",
    re: new RegExp(String.raw`(?:^|[\s\x60'"(=:])/home/${PLACEHOLDER}[^/\s\x60'")]+`),
  },
  {
    kind: "メールアドレス",
    re: /[A-Za-z0-9._%+-]+@(?!users\.noreply\.github\.com\b|noreply\.github\.com\b|example\.(?:com|org|net)\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}/,
  },
  {
    kind: "電話番号らしき数字列",
    re: /(?<![\d-])0\d{1,4}-\d{1,4}-\d{4}(?![\d-])/,
  },
];

function denylist() {
  const raw = process.env.PRIVACY_DENYLIST ?? "";
  return raw
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter((s) => s.length >= 3);
}

const DENY = denylist().map((s) => s.toLowerCase());

/** Returns the list of finding kinds for one line of text. */
function scanLine(line) {
  if (line.includes(ALLOW_MARKER)) return [];
  const kinds = [];
  for (const rule of RULES) {
    if (rule.re.test(line)) kinds.push(rule.kind);
  }
  const lower = line.toLowerCase();
  if (DENY.some((d) => lower.includes(d))) kinds.push("PRIVACY_DENYLISTに登録された文字列");
  return kinds;
}

async function* walk(dir) {
  const entries = await readdir(dir, { withFileTypes: true });
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) yield* walk(full);
    } else if (entry.isFile()) {
      if (SKIP_FILES.has(entry.name)) continue;
      if (BINARY_EXT.has(path.extname(entry.name).toLowerCase())) continue;
      yield full;
    }
  }
}

async function scanTree(root) {
  const findings = [];
  let fileCount = 0;
  for await (const file of walk(root)) {
    let text;
    try {
      text = await readFile(file, "utf8");
    } catch {
      continue;
    }
    if (text.includes("\u0000")) continue; // binary
    fileCount += 1;
    const rel = path.relative(root, file).split(path.sep).join("/");
    text.split(/\r?\n/).forEach((line, i) => {
      for (const kind of scanLine(line)) findings.push(`${rel}:${i + 1}: ${kind}`);
    });
  }
  return { findings, unit: `${fileCount} ファイル` };
}

/** Scan only lines added by the commits selected by `revArgs` (git rev-list syntax). */
function scanRange(revArgs) {
  const result = spawnSync(
    "git",
    ["log", "-p", "-U0", "--no-color", "--no-ext-diff", "--format=commit:%h", ...revArgs],
    { encoding: "utf8", maxBuffer: 256 * 1024 * 1024 },
  );
  if (result.error || result.status !== 0) {
    throw new Error(
      `git log に失敗しました: ${(result.stderr ?? result.error?.message ?? "").trim()}`,
    );
  }

  const findings = [];
  const seen = new Set();
  let commit = "";
  let file = "";
  let newLine = 0;
  let commitCount = 0;

  for (const line of result.stdout.split(/\r?\n/)) {
    if (line.startsWith("commit:")) {
      commit = line.slice("commit:".length);
      commitCount += 1;
    } else if (line.startsWith("+++ ")) {
      const name = line.slice(4);
      file = name === "/dev/null" ? "" : name.replace(/^b\//, "");
    } else if (line.startsWith("@@")) {
      const m = /\+(\d+)(?:,\d+)?/.exec(line);
      newLine = m ? Number.parseInt(m[1], 10) : 0;
    } else if (line.startsWith("+") && file && !BINARY_EXT.has(path.extname(file).toLowerCase())) {
      if (!SKIP_FILES.has(path.basename(file))) {
        for (const kind of scanLine(line.slice(1))) {
          const key = `${file}:${newLine}:${kind}`;
          if (!seen.has(key)) {
            seen.add(key);
            findings.push(`${file}:${newLine}: ${kind} (コミット ${commit})`);
          }
        }
      }
      newLine += 1;
    }
  }
  return { findings, unit: `${commitCount} コミットの追加行` };
}

const NOREPLY = /@users\.noreply\.github\.com$|^noreply@github\.com$/;

/**
 * Author / committer e-mail addresses of the selected commits must be GitHub noreply
 * addresses. The diff scan cannot see them, and a squash merge made on GitHub uses the
 * merging account's default e-mail address as the author.
 */
function scanIdentities(revArgs) {
  const result = spawnSync("git", ["log", "--format=%h %ae %ce", ...revArgs], {
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
  });
  if (result.error || result.status !== 0) {
    throw new Error(
      `git log に失敗しました: ${(result.stderr ?? result.error?.message ?? "").trim()}`,
    );
  }
  const findings = [];
  for (const line of result.stdout.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const [sha, author, committer] = line.trim().split(/\s+/);
    if (author && !NOREPLY.test(author))
      findings.push(`コミット ${sha}: 作成者のメールアドレスがnoreplyではありません`);
    if (committer && !NOREPLY.test(committer))
      findings.push(`コミット ${sha}: コミッターのメールアドレスがnoreplyではありません`);
  }
  return findings;
}

async function main() {
  const args = process.argv.slice(2);
  let outcome;
  try {
    if (args[0] === "--identities") {
      // Check commit author/committer e-mail addresses only (no diff scan).
      const findings = scanIdentities(args.slice(1));
      if (findings.length > 0) {
        for (const f of findings) console.error(`[check-personal-info] ${f}`);
        console.error(
          `[check-personal-info] ${findings.length} 件の指摘があります（値は表示しません）。`,
        );
        process.exitCode = 1;
        return;
      }
      console.log("[check-personal-info] OK: コミットの作成者・コミッターはすべてnoreplyです。");
      return;
    }
    if (args[0] === "--range") {
      if (args.length < 2) {
        console.error("[check-personal-info] --range にはgitのリビジョン指定が必要です。");
        process.exitCode = 2;
        return;
      }
      outcome = scanRange(args.slice(1));
    } else {
      outcome = await scanTree(path.resolve(args[0] ?? "."));
    }
  } catch (error) {
    console.error(`[check-personal-info] 検査に失敗しました: ${error.message}`);
    process.exitCode = 2;
    return;
  }

  const { findings, unit } = outcome;
  if (findings.length > 0) {
    for (const f of findings) console.error(`[check-personal-info] ${f}`);
    console.error(
      `[check-personal-info] ${findings.length} 件の指摘があります（値は表示しません）。パスは~や<name>などの一般表記に置き換えてください。`,
    );
    process.exitCode = 1;
    return;
  }
  console.log(`[check-personal-info] OK: ${unit}を検査し、指摘はありませんでした。`);
}

await main();
