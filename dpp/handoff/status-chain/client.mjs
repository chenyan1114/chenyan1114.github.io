/* Client for the status management and anchoring API (openapi.json). Browser or Node 20+, no dependencies.
   Types: client.d.ts. The token is a tenant API key (or the literal mock tokens against mock-server.mjs);
   pass a function if it can change. Never log tokens or store them in a repo.

   Writes that must not happen twice (transition, requestAnchor) take an Idempotency-Key: create one per intended
   operation with newKey(), keep it with the exact payload, and reuse both for every retry. withRetry() does that
   for network errors, 502/503 and 429 (honouring Retry-After); it never retries 4xx answers that mean "no". */

export class DppApiError extends Error {
  constructor(status, code, description, { retryAfter = null, body = null } = {}) {
    super(description || code);
    this.name = "DppApiError";
    this.status = status;          // 0 = no HTTP response (network error, or CORS hid it)
    this.code = code;              // the API's machine-readable `error`
    this.retryAfter = retryAfter;  // seconds, from Retry-After
    this.body = body;
  }
  get retryable() { return this.status === 0 || this.status === 429 || this.status === 502 || this.status === 503; }
}

export const newKey = () => globalThis.crypto.randomUUID();

/* Run fn (which must reuse the same key and payload) until it succeeds or fails for good */
export async function withRetry(fn, { attempts = 4, baseMs = 500, maxMs = 8000, sleep = (ms) => new Promise((ok) => setTimeout(ok, ms)) } = {}) {
  for (let i = 1; ; i++) {
    try {
      return await fn();
    } catch (e) {
      if (!(e instanceof DppApiError) || !e.retryable || i >= attempts) throw e;
      await sleep(e.retryAfter != null ? e.retryAfter * 1000 : Math.min(maxMs, baseMs * 2 ** (i - 1)));
    }
  }
}

export class DppStatusChainClient {
  /** @param {string} origin bare origin: https://…, or http://localhost / 127.0.0.1 for development */
  constructor(origin, token, { fetch: fetchImpl = globalThis.fetch.bind(globalThis) } = {}) {
    const url = new URL(origin);
    if (url.pathname !== "/" || url.search || url.hash || url.username || url.password) throw new Error("origin must be a bare origin");
    const local = url.hostname === "localhost" || url.hostname === "127.0.0.1";
    if (url.protocol !== "https:" && !(url.protocol === "http:" && local)) throw new Error("HTTPS required except for localhost development");
    this.origin = url.origin;
    this.token = typeof token === "function" ? token : () => token;
    this.fetch = fetchImpl;
    this.last = null; // { status, replayed, retryAfter } of the latest response
  }

  async send(method, path, { body, idempotencyKey } = {}) {
    const token = await this.token();
    if (!token || /\s/.test(token)) throw new Error("missing or malformed token");
    const headers = { Authorization: "Bearer " + token, Accept: "application/json" };
    if (body !== undefined) headers["Content-Type"] = "application/json";
    if (idempotencyKey !== undefined) headers["Idempotency-Key"] = idempotencyKey;
    let res;
    try {
      res = await this.fetch(this.origin + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), redirect: "error", cache: "no-store" });
    } catch (e) {
      throw new DppApiError(0, "network_error", `連不上 API（網路中斷，或瀏覽器因 CORS 擋下回應）：${e.message}`);
    }
    const retryAfter = res.headers.get("Retry-After") !== null ? Number(res.headers.get("Retry-After")) : null;
    this.last = { status: res.status, replayed: res.headers.get("Idempotent-Replayed") === "true", retryAfter };
    let data = null;
    try { data = await res.json(); } catch { /* not JSON (e.g. a proxy error page) */ }
    if (!res.ok) throw new DppApiError(res.status, data?.error ?? `http_${res.status}`, data?.error_description ?? `HTTP ${res.status}`, { retryAfter, body: data });
    return data;
  }

  credentials() { return this.send("GET", "/api/v1/credentials"); }
  credentialStatus(credentialId) { return this.send("GET", "/api/v1/credentials/status?" + new URLSearchParams({ credential_id: credentialId })); }
  transition(request, idempotencyKey) {
    if (!idempotencyKey) throw new Error("Idempotency-Key required");
    return this.send("POST", "/api/v1/credentials/transition", { body: request, idempotencyKey });
  }
  chainAccount() { return this.send("GET", "/api/v1/chain/account"); }
  requestAnchor(kind, idempotencyKey) {
    if (!idempotencyKey) throw new Error("Idempotency-Key required");
    return this.send("POST", "/api/v1/chain/anchors", { body: { kind }, idempotencyKey });
  }
  anchors() { return this.send("GET", "/api/v1/chain/anchors"); }
  anchor(id) { return this.send("GET", "/api/v1/chain/anchors/" + encodeURIComponent(id)); }

  /* Poll a job until it is confirmed or failed; onUpdate sees every state change */
  async waitForAnchor(id, { intervalMs = 3000, timeoutMs = 10 * 60 * 1000, signal, onUpdate } = {}) {
    const until = Date.now() + timeoutMs;
    let seen = null;
    for (;;) {
      if (signal?.aborted) throw new Error("aborted");
      const job = await withRetry(() => this.anchor(id));
      if (job.state !== seen) { seen = job.state; onUpdate?.(job); }
      if (job.state === "confirmed" || job.state === "failed") return job;
      if (Date.now() > until) throw new Error(`上鏈工作 ${id} 在時限內沒有完成（目前 ${job.state}）`);
      await new Promise((ok) => setTimeout(ok, intervalMs));
    }
  }
}
