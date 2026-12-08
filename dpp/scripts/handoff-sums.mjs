/* Writes SHA256SUMS.json for a handoff package, so the receiver can check every file arrived unchanged.
   Run after editing any file in it: npm run handoff:sums   (default folder handoff/status-chain) */
import fs from "node:fs";
import path from "node:path";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const dir = path.resolve(ROOT, process.argv[2] ?? "handoff/status-chain");
const sums = {};
for (const f of fs.readdirSync(dir).filter((f) => f !== "SHA256SUMS.json" && fs.statSync(path.join(dir, f)).isFile()).sort()) {
  sums[f] = createHash("sha256").update(fs.readFileSync(path.join(dir, f))).digest("hex");
}
fs.writeFileSync(path.join(dir, "SHA256SUMS.json"), JSON.stringify(sums, null, 2) + "\n");
console.log(`${Object.keys(sums).length} files → ${path.relative(ROOT, path.join(dir, "SHA256SUMS.json"))}`);
