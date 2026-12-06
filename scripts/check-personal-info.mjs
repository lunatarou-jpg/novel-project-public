#!/usr/bin/env node
// Scan a directory tree for personal information that should not be committed:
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
// Usage: node scripts/check-personal-info.mjs [root-dir]
// Exit code: 0 = clean, 1 = findings, 2 = usage / read error.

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

async function main() {
  const root = path.resolve(process.argv[2] ?? ".");
  const deny = denylist().map((s) => s.toLowerCase());
  const findings = [];
  let fileCount = 0;

  try {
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
      const lines = text.split(/\r?\n/);
      lines.forEach((line, i) => {
        if (line.includes(ALLOW_MARKER)) return;
        for (const rule of RULES) {
          if (rule.re.test(line)) findings.push(`${rel}:${i + 1}: ${rule.kind}`);
        }
        const lower = line.toLowerCase();
        if (deny.some((d) => lower.includes(d))) {
          findings.push(`${rel}:${i + 1}: PRIVACY_DENYLISTに登録された文字列`);
        }
      });
    }
  } catch (error) {
    console.error(`[check-personal-info] 読み込みに失敗しました: ${error.message}`);
    process.exitCode = 2;
    return;
  }

  if (findings.length > 0) {
    for (const f of findings) console.error(`[check-personal-info] ${f}`);
    console.error(
      `[check-personal-info] ${findings.length} 件の指摘があります（値は表示しません）。パスは~や<name>などの一般表記に置き換えてください。`,
    );
    process.exitCode = 1;
    return;
  }
  console.log(`[check-personal-info] OK: ${fileCount} ファイルを検査し、指摘はありませんでした。`);
}

await main();
