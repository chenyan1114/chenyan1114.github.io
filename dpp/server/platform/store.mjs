/* Persistent storage for the platform backend: one JSON document (the platform state), written atomically,
   with rotating backups and an append-only archive of every credential the platform ever published.
   This is the "data storage, archiving and persistence" part of a DPP service in its simplest form; the same
   interface (read / write / archive / snapshot) can be backed by PostgreSQL later. Files live in the data
   directory (gitignored): it holds the custodial keys of the demo tenants, so it must never be published. */
import fs from "node:fs";
import path from "node:path";
import { createHash } from "node:crypto";

export function createFileStore(dir, { backupEveryMs = 5 * 60 * 1000, keepBackups = 20 } = {}) {
  const statePath = path.join(dir, "state.json");
  const backupDir = path.join(dir, "backups");
  const archiveDir = path.join(dir, "archive");
  for (const d of [dir, backupDir, archiveDir]) fs.mkdirSync(d, { recursive: true });
  let cache = fs.existsSync(statePath) ? fs.readFileSync(statePath, "utf8") : null;
  let lastBackup = 0;

  // write to a temporary file, then rename: a crash never leaves a half-written state.json
  const atomicWrite = (file, text) => {
    const tmp = `${file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, text);
    fs.renameSync(tmp, file);
  };

  const store = {
    dir,
    read: () => cache,
    write(text) {
      if (text === cache) return;
      if (cache !== null && Date.now() - lastBackup >= backupEveryMs) store.snapshot();
      atomicWrite(statePath, text);
      cache = text;
    },
    clear() {
      cache = null;
      fs.rmSync(statePath, { force: true });
    },
    /* Copy the current state into backups/, keeping the newest `keepBackups` copies */
    snapshot() {
      if (cache === null) return null;
      const name = `state-${new Date().toISOString().replace(/[:.]/g, "-")}.json`;
      fs.writeFileSync(path.join(backupDir, name), cache);
      lastBackup = Date.now();
      const all = fs.readdirSync(backupDir).filter((f) => f.endsWith(".json")).sort();
      for (const old of all.slice(0, Math.max(0, all.length - keepBackups))) fs.rmSync(path.join(backupDir, old));
      return name;
    },
    backups: () => fs.readdirSync(backupDir).filter((f) => f.endsWith(".json")).sort(),
    /* Append-only: a document is stored under the SHA-256 of its bytes and never changed or deleted */
    archive(kind, doc) {
      const text = JSON.stringify(doc);
      const hash = createHash("sha256").update(text).digest("hex");
      const file = path.join(archiveDir, `${kind}-${hash}.json`);
      if (!fs.existsSync(file)) fs.writeFileSync(file, text);
      return hash;
    },
    archived: () => fs.readdirSync(archiveDir).filter((f) => f.endsWith(".json")),
  };
  return store;
}
