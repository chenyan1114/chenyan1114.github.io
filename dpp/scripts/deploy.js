/* Publish this course project to https://chenyan1114.github.io/dpp/ (the public site repo holds it).
   Copies the source (the demo page, the platform prototype, the EUDI/VP server, tests and tooling) into
   ../chenyan1114.github.io/dpp/, then commits and pushes that public repo (GitHub Pages serves the page).
   Only committed versions are deployed, so a deploy always maps to a commit here. Local-only material
   (docs/, keys/, data/, CLAUDE.md, .claude/, node_modules/) is never copied.

   npm run deploy               copy, commit and push
   npm run deploy -- --dry-run  copy and show what would change, without committing */
"use strict";
const fs = require("fs");
const path = require("path");
const { execFileSync } = require("child_process");

const ROOT = path.join(__dirname, "..");
const SITE = path.resolve(process.env.DEPLOY_SITE_DIR || path.join(ROOT, "..", "chenyan1114.github.io"));
const TARGET = path.join(SITE, "dpp");
const FILES = ["index.html", "js", "examples", "img", "platform", "handoff", "server", "test", "scripts",
  "package.json", "package-lock.json", "README.md", ".gitattributes"]; // docs, keys, data and tooling stay local
const dryRun = process.argv.includes("--dry-run");

const git = (cwd, ...args) => execFileSync("git", args, { cwd, encoding: "utf8" }).trim();
const fail = (msg) => { console.error("deploy: " + msg); process.exit(1); };

// 1. The deployed files must be committed here, so the deploy can name its source commit
if (git(ROOT, "status", "--porcelain", "--", ...FILES)) fail(`uncommitted changes in ${FILES.join(", ")}; commit them first`);
const source = `${git(ROOT, "rev-parse", "--abbrev-ref", "HEAD")}@${git(ROOT, "rev-parse", "--short", "HEAD")}`;

// 2. The site repo must exist and have nothing else pending
if (!fs.existsSync(path.join(SITE, ".git"))) fail(`site repo not found at ${SITE}`);
if (git(SITE, "status", "--porcelain")) fail(`site repo ${SITE} has uncommitted changes; clean it first`);

// Undo the copy; safe because the site repo was verified clean before anything was touched
const restoreSite = () => { git(SITE, "reset", "-q", "--hard"); git(SITE, "clean", "-fdq", "--", "dpp"); };

// 3. Replace dpp/ with the allowlisted files exactly as committed at HEAD. Only tracked files: the
//    working tree also holds ignored ones (server/keys/, data/) that must never leave this machine.
fs.rmSync(TARGET, { recursive: true, force: true });
const tracked = git(ROOT, "ls-tree", "-r", "--name-only", "-z", "HEAD", "--", ...FILES).split("\0").filter(Boolean);
for (const f of tracked) {
  const out = path.join(TARGET, f);
  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, execFileSync("git", ["show", `HEAD:${f}`], { cwd: ROOT, maxBuffer: 64 << 20 }));
}

// 4. Refuse to publish anything that looks like a private key
const walk = (dir) => fs.readdirSync(dir, { withFileTypes: true })
  .flatMap((e) => (e.isDirectory() ? walk(path.join(dir, e.name)) : [path.join(dir, e.name)]));
for (const file of walk(TARGET)) {
  const text = fs.readFileSync(file, "utf8");
  if (file.endsWith(".key.json") || /"privateKeyJwk"\s*:|"d"\s*:\s*"[A-Za-z0-9_-]{40,}"/.test(text)) {
    restoreSite();
    fail(`refusing to publish ${path.relative(TARGET, file)}: it looks like a private key`);
  }
}

git(SITE, "add", "-A", "dpp");
const changes = git(SITE, "diff", "--cached", "--stat");
if (!changes) { restoreSite(); console.log(`deploy: nothing changed (source ${source})`); process.exit(0); }
console.log(changes);
if (dryRun) {
  restoreSite();
  console.log("deploy: dry run only; nothing was committed or pushed");
  process.exit(0);
}
git(SITE, "commit", "-q", "-m", `Deploy dpp demo from ${source}`);
git(SITE, "push", "-q", "origin", "HEAD");
console.log(`deploy: pushed ${source} → https://chenyan1114.github.io/dpp/ (GitHub Pages updates in about a minute)`);
