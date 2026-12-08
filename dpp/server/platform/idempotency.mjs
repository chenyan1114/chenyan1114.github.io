/* Idempotency-Key for write requests that must not happen twice (a status change, an on-chain transaction).
   The client picks a key per intended operation and resends the exact same request with the same key after a timeout
   or a network error. The first successful response is stored under (tenant, key) with a fingerprint of the request:
   - same key, same request        → the stored response again (header Idempotent-Replayed: true), nothing re-run;
   - same key, different request   → 409 idempotency_conflict;
   - same key while the first call is still running → 409 idempotency_in_progress.
   Only successful (2xx) responses are stored: a rejected request changed nothing, so it may be fixed and retried.
   Entries expire after `ttlMs` (24 h). Stored in the data directory (gitignored), written atomically. */
import fs from "node:fs";
import path from "node:path";
import { createHash } from "node:crypto";

export const IDEMPOTENCY_KEY = /^[\x21-\x7e]{8,128}$/; // visible ASCII, like the handoff contract

/* JSON with sorted keys, so { a, b } and { b, a } are the same request */
const canonical = (v) => Array.isArray(v) ? `[${v.map(canonical).join(",")}]`
  : v && typeof v === "object" ? `{${Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canonical(v[k])).join(",")}}`
  : JSON.stringify(v ?? null);

export function createIdempotency(dir, { ttlMs = 24 * 3600 * 1000, now = () => Date.now() } = {}) {
  const file = path.join(dir, "idempotency.json");
  let entries = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, "utf8")) : {};
  const running = new Set();
  const save = () => {
    const cutoff = now() - ttlMs;
    entries = Object.fromEntries(Object.entries(entries).filter(([, e]) => e.at >= cutoff));
    const tmp = `${file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(entries));
    fs.renameSync(tmp, file);
  };
  return {
    fingerprint: (method, pathAndQuery, body) => createHash("sha256").update(`${method} ${pathAndQuery}\n${canonical(body)}`).digest("hex"),
    /* { replay: { status, body } } | { conflict: "idempotency_conflict" | "idempotency_in_progress" } | { fresh: true } */
    begin(scope, key, fingerprint) {
      const id = `${scope}:${key}`;
      const e = entries[id];
      if (e && e.at >= now() - ttlMs) return e.fingerprint === fingerprint ? { replay: e } : { conflict: "idempotency_conflict" };
      if (running.has(id)) return { conflict: "idempotency_in_progress" };
      running.add(id);
      return { fresh: true };
    },
    finish(scope, key, fingerprint, response) {
      const id = `${scope}:${key}`;
      running.delete(id);
      if (!response || response.status < 200 || response.status >= 300) return;
      entries[id] = { fingerprint, status: response.status, body: response.body, at: now() };
      save();
    },
  };
}
