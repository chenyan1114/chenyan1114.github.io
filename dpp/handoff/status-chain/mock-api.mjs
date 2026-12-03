/* The mock of the status management and anchoring API (openapi.json), as a plain request handler with no Node
   imports, so it runs both behind mock-server.mjs (Node) and inside a web page (demo.html), where it stands in for
   the server. SIMULATION ONLY: no signatures, no status list credentials, no blockchain; anchoring jobs walk
   queued → submitted → confirmed on timers, with made-up transaction hashes. WebCrypto for hashes and ids.
   Tokens: mock-tenant-a (issuer), mock-tenant-b (holder), mock-operator (platform operator). */

export const MOCK_TOKENS = { "mock-tenant-a": "tenant-a", "mock-tenant-b": "tenant-b", "mock-operator": "operator" };
export const MOCK_ACCOUNT = "0x00000000000000000000000000000000DeaDBeef";
const KEY = /^[\x21-\x7e]{8,128}$/;
const TRANSITIONS = {
  suspend: { purpose: "suspension", on: true, from: ["active"] },
  reinstate: { purpose: "suspension", on: false, from: ["suspended"] },
  revoke: { purpose: "revocation", on: true, from: ["active", "suspended"] },
};
const sha = async (s) => "0x" + [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)))].map((b) => b.toString(16).padStart(2, "0")).join("");
const canonical = (v) => Array.isArray(v) ? `[${v.map(canonical).join(",")}]`
  : v && typeof v === "object" ? `{${Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canonical(v[k])).join(",")}}` : JSON.stringify(v ?? null);
const fail = (status, error, description, headers) => Object.assign(new Error(description), { status, error, headers });

export function createMockApi({ dailyLimit = 20, stepMs = { submitted: 300, confirmed: 900 } } = {}) {
  // Two status lists of tenant A; three credentials issued by A to B, one of them with on-chain status
  const lists = {};
  for (const purpose of ["revocation", "suspension"]) {
    const url = `https://status.mock.example/tenant-a/${purpose}`;
    lists[url] = { url, purpose, orgId: "tenant-a", set: new Set(), version: 1, anchored: null };
  }
  const digestOf = (l) => sha(`${l.url}|${l.version}|${[...l.set].sort((a, b) => a - b).join(",")}`);
  const credentials = {};
  const add = (n, chain) => {
    const id = `urn:uuid:00000000-0000-4000-8000-00000000000${n}`;
    credentials[id] = { id, type: "IsoCertificationCredential", issuer: "did:web:issuer.mock.example", issuerOrg: "tenant-a", holderOrg: "tenant-b", kind: "iso",
      entries: chain ? [] : Object.values(lists).map((l, i) => ({ purpose: l.purpose, list_url: l.url, index: 1000 * n + i })), chain };
  };
  add(1);
  add(2);
  add(3, true);
  const state = (c) => {
    const on = (p) => c.entries.some((e) => e.purpose === p && lists[e.list_url].set.has(e.index));
    return on("revocation") ? "revoked" : on("suspension") ? "suspended" : "active";
  };
  const statusView = async (c) => ({
    credential_id: c.id, type: c.type, issuer: c.issuer, method: c.chain ? "chain" : "status-list", state: c.chain ? null : state(c),
    entries: await Promise.all(c.entries.map(async (e) => {
      const l = lists[e.list_url], digest = await digestOf(l), a = l.anchored;
      return { purpose: e.purpose, list_url: e.list_url, index: e.index, set: l.set.has(e.index), list_digest: digest,
        anchor: { state: !a ? "never" : a.digest === digest ? "current" : "behind", uid: a?.uid ?? null, tx_hash: a?.tx ?? null, block: a?.block ?? null, at: a?.at ?? null } };
    })),
    ...(c.chain && { note: "SIMULATED: status recorded on chain by the issuer's own account" }),
  });
  function credentialFor(org, id) {
    const c = credentials[id];
    if (!c || !(org === "operator" || c.issuerOrg === org || c.holderOrg === org)) throw fail(404, "not_found", "找不到這張憑證（或你不是它的發證者、持有人）");
    return c;
  }

  const jobs = [], replays = new Map(), running = new Set();
  let block = 9000000, n = 0;
  const pendingFor = async (orgId) => {
    const out = [];
    for (const l of Object.values(lists)) if ((orgId === "operator" || l.orgId === orgId) && l.anchored?.digest !== await digestOf(l)) out.push(l);
    return out;
  };
  const view = (j) => ({ ...j, explorer: j.tx_hash ? `https://sepolia.etherscan.io/tx/${j.tx_hash}` : null, attestations: j.attestation_uids.map((u) => `https://sepolia.easscan.org/attestation/view/${u}`), mock: true });
  const later = (ms, fn) => { const t = setTimeout(fn, ms); t?.unref?.(); };
  function advance(j) {
    later(stepMs.submitted, async () => {
      j.state = "submitted";
      j.tx_hash = await sha(`tx-${++n}`);
      j.updated_at = new Date().toISOString();
      later(stepMs.confirmed - stepMs.submitted, async () => {
        j.block = ++block;
        j.attestation_uids = await Promise.all((j.lists ?? [{}]).map((_, i) => sha(`att-${n}-${i}`)));
        for (const [i, item] of (j.lists ?? []).entries()) lists[item.url].anchored = { digest: item.digest, uid: j.attestation_uids[i], tx: j.tx_hash, block: j.block, at: new Date().toISOString() };
        j.state = "confirmed";
        j.updated_at = new Date().toISOString();
      });
    });
  }
  async function requestAnchor(orgId, kind) {
    if (!["status-lists", "audit-head"].includes(kind)) throw fail(400, "invalid_request", "kind 必須是 status-lists／audit-head");
    if (kind === "audit-head" && orgId !== "operator") throw fail(403, "forbidden", "只有平台營運能錨定稽核鏈頭");
    const open = jobs.find((j) => j.tenant === orgId && j.kind === kind && j.state === "queued");
    if (open) return open;
    const pending = kind === "status-lists" ? await pendingFor(orgId) : [];
    if (kind === "status-lists" && !pending.length) throw fail(409, "nothing_to_anchor", "所有狀態清單都已錨定到最新版本");
    const today = new Date().toISOString().slice(0, 10);
    if (jobs.filter((j) => j.tenant === orgId && j.created_at.startsWith(today)).length >= dailyLimit) {
      throw fail(429, "quota_exceeded", `今天已達每日上限 ${dailyLimit}`, { "Retry-After": "3600" });
    }
    const at = new Date().toISOString();
    const j = { id: "anc_" + crypto.randomUUID(), kind, state: "queued", tenant: orgId, created_at: at, updated_at: at, chain_id: 11155111, account: MOCK_ACCOUNT,
      lists: kind === "status-lists" ? await Promise.all(pending.map(async (l) => ({ url: l.url, purpose: l.purpose, digest: await digestOf(l) }))) : null,
      audit_seq: kind === "audit-head" ? 42 : null, schema_tx: null, tx_hash: null, block: null, attestation_uids: [], note: null, error: null, attempts: 0, retry_at: null };
    jobs.push(j);
    advance(j);
    return j;
  }

  const routes = [
    ["GET", /^\/api\/v1\/credentials$/, async (org) => Object.values(credentials).filter((c) => org === "operator" || c.issuerOrg === org || c.holderOrg === org)
      .map((c) => ({ id: c.id, kind: c.kind, issued: c.issuerOrg === org, status: c.chain ? "chain" : state(c), type: c.type }))],
    ["GET", /^\/api\/v1\/credentials\/status$/, (org, { url }) => statusView(credentialFor(org, url.searchParams.get("credential_id")))],
    ["POST", /^\/api\/v1\/credentials\/transition$/, async (org, { body }) => {
      const t = TRANSITIONS[body?.action];
      if (typeof body?.credential_id !== "string" || !t) throw fail(400, "invalid_request", "需要 credential_id 與 action（suspend／reinstate／revoke）");
      if (body.anchor !== undefined && typeof body.anchor !== "boolean") throw fail(400, "invalid_request", "anchor 必須是 true 或 false");
      const c = credentialFor(org, body.credential_id);
      if (c.issuerOrg !== org) throw fail(403, "forbidden", "只有發證者能改這張憑證的狀態");
      if (c.chain) throw fail(409, "chain_status", "這張憑證的狀態記在鏈上");
      const from = state(c);
      if (from === "revoked") throw fail(409, "already_revoked", "這張憑證已經撤銷；撤銷不能還原");
      if (!t.from.includes(from)) throw fail(409, "invalid_transition", `目前狀態是 ${from}，不能 ${body.action}`);
      const e = c.entries.find((x) => x.purpose === t.purpose), l = lists[e.list_url];
      if (t.on) l.set.add(e.index); else l.set.delete(e.index);
      l.version++;
      let anchor = null;
      if (body.anchor) {
        try { anchor = view(await requestAnchor(org, "status-lists")); } catch (err) { anchor = { error: err.error, error_description: err.message }; }
      }
      return { previous_state: from, ...(await statusView(c)), anchor };
    }, { idempotent: true }],
    ["GET", /^\/api\/v1\/chain\/account$/, async () => ({ address: MOCK_ACCOUNT, chain_id: 11155111, network: "sepolia", balance_wei: "1000000000000000000",
      anchoring_account: MOCK_ACCOUNT, published_account: MOCK_ACCOUNT, usable: true, problem: null, daily_limit: dailyLimit, mock: true })],
    ["POST", /^\/api\/v1\/chain\/anchors$/, async (org, { body }) => view(await requestAnchor(org, body?.kind)), { idempotent: true, status: 202 }],
    ["GET", /^\/api\/v1\/chain\/anchors$/, async (org) => ({ jobs: jobs.filter((j) => org === "operator" || j.tenant === org).map(view).reverse() })],
    ["GET", /^\/api\/v1\/chain\/anchors\/(?<id>[\w-]+)$/, async (org, { params }) => {
      const j = jobs.find((x) => x.id === params.id && (org === "operator" || x.tenant === org));
      if (!j) throw fail(404, "not_found", "找不到這個上鏈工作");
      return view(j);
    }],
  ];

  /* One request: { method, url (absolute or a path), headers (lower-case names), body (text or null) } →
     { status, headers, body (an object) }. Never throws. */
  async function handle({ method, url, headers = {}, body = null }) {
    const extra = {};
    try {
      const u = new URL(url, "http://127.0.0.1");
      if (u.pathname === "/mock/health") return { status: 200, headers: extra, body: { mode: "SIMULATED_LOCAL_ONLY", signing: false, chain: false } };
      const route = routes.find(([m, re]) => m === method && re.test(u.pathname));
      if (!route) throw fail(404, "not_found", "沒有這個 API");
      const [, re, fn, opts = {}] = route;
      const org = MOCK_TOKENS[/^Bearer (\S+)$/.exec(headers.authorization ?? "")?.[1]];
      if (!org) throw fail(401, "unauthorized", "Mock 只接受 mock-tenant-a、mock-tenant-b、mock-operator");
      let data = null;
      if (method === "POST") {
        if (!(headers["content-type"] ?? "").startsWith("application/json")) throw fail(415, "unsupported_media_type", "只接受 application/json");
        try { data = JSON.parse(body || "null"); } catch { throw fail(400, "invalid_json", "請求內容不是 JSON"); }
      }
      const ctx = { url: u, body: data, params: re.exec(u.pathname).groups ?? {} };
      if (!opts.idempotent) return { status: 200, headers: extra, body: await fn(org, ctx) };
      const key = headers["idempotency-key"];
      if (!key || !KEY.test(key)) throw fail(400, "idempotency_key_required", "這個 API 需要 Idempotency-Key 標頭");
      const id = `${org}:${key}`, fp = await sha(`${method} ${u.pathname}${u.search}\n${canonical(data)}`);
      const prev = replays.get(id);
      if (prev) {
        if (prev.fp !== fp) throw fail(409, "idempotency_conflict", "這把 Idempotency-Key 已經用在內容不同的請求上");
        return { status: prev.status, headers: { "Idempotent-Replayed": "true" }, body: prev.body };
      }
      if (running.has(id)) throw fail(409, "idempotency_in_progress", "同一把 key 的請求還在處理中");
      running.add(id);
      try {
        const out = await fn(org, ctx), status = opts.status ?? 200;
        replays.set(id, { fp, status, body: out });
        return { status, headers: extra, body: out };
      } finally {
        running.delete(id);
      }
    } catch (e) {
      return { status: e.status ?? 500, headers: { ...extra, ...e.headers }, body: { error: e.error ?? "internal_error", error_description: e.message } };
    }
  }

  /* A fetch() that answers from this mock: give it to client.mjs ({ fetch }) or call it like fetch */
  async function mockFetch(input, init = {}) {
    const headers = Object.fromEntries(Object.entries(init.headers ?? {}).map(([k, v]) => [k.toLowerCase(), v]));
    const r = await handle({ method: init.method ?? "GET", url: String(input), headers, body: init.body ?? null });
    return new Response(JSON.stringify(r.body), { status: r.status, headers: { "Content-Type": "application/json", "X-DPP-Mock": "true", ...r.headers } });
  }
  return { handle, fetch: mockFetch };
}
