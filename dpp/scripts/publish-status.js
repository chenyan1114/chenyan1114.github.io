/* Publish status lists signed in the page (🚫 撤銷與暫停 → 下載) to the issuer's website.
   Each file is a BitstringStatusListCredential; its id is the URL it must be served at, e.g.
   https://chenyan1114.github.io/status/revocation.json → <site repo>/status/revocation.json.
   Then commits and pushes the public site repo, like npm run deploy.

   npm run publish-status -- <file.json> [more files]            copy, commit and push
   npm run publish-status -- <file.json> --dry-run                copy and show what would change */
"use strict";
const fs = require("fs");
const path = require("path");
const { execFileSync } = require("child_process");

const ROOT = path.join(__dirname, "..");
const SITE = path.resolve(process.env.DEPLOY_SITE_DIR || path.join(ROOT, "..", "chenyan1114.github.io"));
const HOST = process.env.SITE_HOST || "chenyan1114.github.io";
const args = process.argv.slice(2);
const dryRun = args.includes("--dry-run");
const files = args.filter((a) => a !== "--dry-run");

const git = (cwd, ...a) => execFileSync("git", a, { cwd, encoding: "utf8" }).trim();
const fail = (msg) => { console.error("publish-status: " + msg); process.exit(1); };

if (!files.length) fail("give the downloaded list file(s), e.g. npm run publish-status -- ~/Downloads/chenyan1114.github.io-status-revocation.json");
if (!fs.existsSync(path.join(SITE, ".git"))) fail(`site repo not found at ${SITE}`);
if (git(SITE, "status", "--porcelain")) fail(`site repo ${SITE} has uncommitted changes; clean it first`);

// Check everything before touching the site repo
const plan = files.map((file) => {
  const text = fs.readFileSync(file, "utf8");
  if (/"privateKeyJwk"\s*:|"d"\s*:\s*"[A-Za-z0-9_-]{40,}"/.test(text)) fail(`${file} looks like it contains a private key`);
  let vc;
  try { vc = JSON.parse(text); } catch { fail(`${file} is not JSON`); }
  if (![].concat(vc.type ?? []).includes("BitstringStatusListCredential")) fail(`${file} is not a BitstringStatusListCredential`);
  if (!vc.proof?.proofValue) fail(`${file} is not signed`);
  const url = new URL(vc.id);
  if (url.protocol !== "https:" || url.host !== HOST) fail(`${file}: its id ${vc.id} is not on https://${HOST}/`);
  if (!/^\/[\w./-]+\.json$/.test(url.pathname) || url.pathname.includes("..")) fail(`${file}: unexpected path ${url.pathname}`);
  return { file, vc, dest: path.join(SITE, ...url.pathname.split("/").filter(Boolean)), rel: url.pathname.slice(1) };
});

for (const p of plan) {
  fs.mkdirSync(path.dirname(p.dest), { recursive: true });
  fs.writeFileSync(p.dest, JSON.stringify(p.vc, null, 2) + "\n");
}
git(SITE, "add", "--", ...plan.map((p) => p.rel));
const changes = git(SITE, "diff", "--cached", "--stat");
const restore = () => { git(SITE, "reset", "-q", "--hard"); git(SITE, "clean", "-fdq", "--", ...plan.map((p) => p.rel)); };
if (!changes) { restore(); console.log("publish-status: the site already serves these lists"); process.exit(0); }
console.log(changes);
if (dryRun) { restore(); console.log("publish-status: dry run only; nothing was committed or pushed"); process.exit(0); }
git(SITE, "commit", "-q", "-m", `Publish status lists: ${plan.map((p) => p.rel).join(", ")}`);
git(SITE, "push", "-q", "origin", "HEAD");
console.log(`publish-status: pushed ${plan.map((p) => `https://${HOST}/${p.rel}`).join(", ")} (GitHub Pages updates in about a minute, caches up to 10)`);
