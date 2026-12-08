/* REST API of the DPP platform backend (the browser prototype's services, run on the server by runtime.mjs).
   Public (no login):  GS1 Digital Link resolver, public passport JSON, verification, hosted did.json / status
                       lists, the authorised access flow (challenge → VP or SD-JWT → restricted SD-JWT), and the platform
                       console itself (/platform/), which shows public data until someone signs in.
   Signed in:          a session cookie (people, through the console) or `Authorization: Bearer <API key>`
                       (systems). Products, passports, ERP imports, credentials, keys, wallet, events, audit; admins
                       also manage members and API keys. Roles viewer < editor < admin are checked on every call.
   Every request is rate limited (login attempts more strictly); errors are JSON { error, error_description }.
   Requests that change data with a session cookie must be JSON, so a cross-site form can't forge them (the
   cookie is also SameSite=Strict). The resource layout follows the idea of a DPP API; no EN 18222 conformance claim. */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createRuntime } from "./runtime.mjs";
import { createFileStore } from "./store.mjs";
import { createAuth, roleAtLeast } from "./auth.mjs";
import { createChainRelayer } from "./chain.mjs";
import { createIdempotency, IDEMPOTENCY_KEY } from "./idempotency.mjs";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
// The console, the shared engines it loads and the API demo page (handoff/status-chain/demo.html); nothing else from the repo is ever served
const STATIC = /^\/(platform\/index\.html|platform\/js\/[\w.-]+\.js|js\/[\w.-]+\.js|img\/[\w.-]+\.png|handoff\/status-chain\/(demo\.html|[\w-]+\.mjs|openapi\.json|README\.md))$/;
const TYPES = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".mjs": "text/javascript; charset=utf-8", ".json": "application/json; charset=utf-8", ".md": "text/markdown; charset=utf-8", ".png": "image/png" };
const SECURITY_HEADERS = { "X-Content-Type-Options": "nosniff", "Referrer-Policy": "same-origin", "X-Frame-Options": "DENY" };

// API responses are readable from any origin (errors too, or a cross-origin client only sees a network error);
// no cookies travel cross-site (SameSite=Strict), so this exposes nothing a Bearer key doesn't already allow
const CORS = { "Access-Control-Allow-Origin": "*", "Access-Control-Expose-Headers": "Retry-After, Idempotent-Replayed" };
const json = (res, status, body, extra = {}) => {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...SECURITY_HEADERS, ...extra });
  res.end(JSON.stringify(body));
};
const fail = (status, error, description) => Object.assign(new Error(description ?? error), { status, error });
// Password-less demo switching: only for a server started for local use, reached directly on this machine.
// A tunnel also connects from 127.0.0.1, so the address alone proves nothing: the Host header must be local and no
// proxy header may be present.
const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1"]);
const PROXY_HEADERS = ["x-forwarded-for", "cf-connecting-ip", "forwarded", "x-forwarded-host", "x-forwarded-proto", "x-real-ip", "true-client-ip"];
const LOOPBACK = new Set(["127.0.0.1", "::1", "::ffff:127.0.0.1"]);
const cookieOf = (req, name) => (req.headers.cookie ?? "").split(";").map((c) => c.trim().split("=")).find(([k]) => k === name)?.[1];

/* Token bucket per caller: `capacity` requests, refilled at `perSecond` */
function createLimiter({ capacity = 120, perSecond = 2 } = {}) {
  const buckets = new Map();
  return (who) => {
    const now = Date.now();
    const b = buckets.get(who) ?? { tokens: capacity, at: now };
    b.tokens = Math.min(capacity, b.tokens + ((now - b.at) / 1000) * perSecond);
    b.at = now;
    buckets.set(who, b);
    if (b.tokens < 1) return Math.ceil((1 - b.tokens) / perSecond);
    b.tokens -= 1;
    return 0;
  };
}

export async function createPlatformApi({ publicUrl, dataDir, rateLimit, loginLimit, backupEveryMs, onProgress, demoPassword, demoSwitch = false, chain = {} } = {}) {
  publicUrl = publicUrl.replace(/\/+$/, "");
  // never for a server published under another host name, whatever the caller asked for
  demoSwitch = demoSwitch === true && LOCAL_HOSTS.has(new URL(publicUrl).hostname);
  const secureCookie = publicUrl.startsWith("https://");
  const store = createFileStore(dataDir, { backupEveryMs });
  const { P, mutate } = await createRuntime(store, { onProgress });
  const S = () => P.Store.state;
  const auth = createAuth(dataDir, S().orgs, { demoPassword });
  const limited = createLimiter(rateLimit);
  const loginLimited = createLimiter(loginLimit ?? { capacity: 10, perSecond: 0.2 });
  // The platform's own Ethereum account sends anchoring transactions (chain.mjs); writes that must not happen twice
  // carry an Idempotency-Key (idempotency.mjs)
  const relayer = createChainRelayer({ dir: dataDir, P, mutate, ...chain });
  const idem = createIdempotency(dataDir);

  /* ---------- helpers over the services ---------- */
  const linkOf = (item) => publicUrl + P.DppEngine.gs1.path({ gtin: item.gtin, serial: item.serial });
  const itemByPath = (gtin, serial) => {
    let g;
    try { g = P.DppEngine.gs1.gtin14(gtin); } catch (e) { throw fail(400, "invalid_gtin", e.message); }
    const item = P.Catalog.byPath(g, serial);
    if (!item) throw fail(404, "not_found", `找不到 /01/${g}/21/${serial}`);
    return item;
  };
  /* The stored bundle for a GS1 path: the latest published passport plus its restricted SD-JWT (every field disclosable) */
  const bundleOf = (item) => {
    const p = P.Passports.ofItem(item.upi), v = P.Passports.latest(p);
    if (!v) throw fail(404, "not_published", "這個產品的護照還沒有發布");
    return { item, passport: S().credentials[v.vcId].vc, restricted: v.restricted ?? null, version: v };
  };
  const ownPassport = (org, id) => {
    const p = S().passports[id];
    if (!p) throw fail(404, "not_found", "找不到這本護照");
    if (S().models[S().items[p.upi].gtin].orgId !== org.id) throw fail(403, "forbidden", "這本護照不屬於你的組織");
    return p;
  };
  const requireKind = (org, kind, what) => { if (org.kind !== kind) throw fail(403, "forbidden", what); };
  const productRow = (item) => {
    const p = P.Passports.ofItem(item.upi), v = P.Passports.latest(p), m = S().models[item.gtin];
    return { upi: item.upi, gtin: item.gtin, serial: item.serial, name: m.name, category: m.category, link: linkOf(item),
      passport: p && { id: p.id, state: p.state, version: v?.version ?? null } };
  };

  /* ---------- status management: one credential's state, and the transitions an issuer may make ---------- */
  const involved = (org, rec) => rec && (org.kind === "root" || rec.issuerOrg === org.id || rec.holderOrg === org.id);
  // Someone else's credential is reported as missing, so its existence doesn't leak
  const credentialFor = (org, id) => {
    const rec = typeof id === "string" ? S().credentials[id] : null;
    if (!involved(org, rec)) throw fail(404, "not_found", "找不到這張憑證（或你不是它的發證者、持有人）");
    return rec;
  };
  const TRANSITIONS = {
    suspend: { purpose: "suspension", on: true, from: ["active"], to: "suspended", event: "suspended" },
    reinstate: { purpose: "suspension", on: false, from: ["suspended"], to: "active", event: "reinstated" },
    revoke: { purpose: "revocation", on: true, from: ["active", "suspended"], to: "revoked", event: "revoked" }, // final
  };
  async function statusView(rec) {
    const onChain = !!P.ChainStatus.kind(rec.vc);
    const entries = [];
    for (const e of P.Issuance.entries(rec.vc).filter((x) => x.type === "BitstringStatusListEntry")) {
      const list = Object.values(S().statusLists).find((l) => l.url === e.statusListCredential);
      const digest = list?.vc ? await P.StatusLedger.digest(list.vc) : null;
      const last = P.StatusLedger.anchored()[e.statusListCredential]?.at(-1) ?? null;
      entries.push({ purpose: e.statusPurpose, list_url: e.statusListCredential, index: Number(e.statusListIndex), set: P.StatusService.isSet(e),
        list_digest: digest,
        anchor: { state: !last ? "never" : last.digest === digest ? "current" : "behind", uid: last?.uid ?? null, tx_hash: last?.tx ?? null, block: last?.block ?? null, at: last?.at ?? null } });
    }
    const viaPlatform = onChain && relayer.recordsHere(rec.vc);
    return {
      credential_id: rec.vc.id, type: [].concat(rec.vc.type).at(-1), issuer: rec.vc.issuer,
      method: onChain ? "chain" : "status-list",
      state: viaPlatform ? relayer.intent(rec.vc.id) : onChain ? null : P.Issuance.statusOf(rec.vc),
      entries,
      ...(viaPlatform && { chain: {
        recorder: relayer.address,
        recorded: (rec.chainLog ?? []).map((l) => ({ action: l.action, tx_hash: l.tx, at: l.at, explorer: `https://sepolia.etherscan.io/tx/${l.tx}` })),
        pending: relayer.list(rec.issuerOrg).filter((j) => j.kind === "credential" && j.credential_id === rec.vc.id && (j.state === "queued" || j.state === "submitted"))
          .map((j) => ({ id: j.id, action: j.action, state: j.state })),
      } }),
      ...(onChain && { note: viaPlatform
        ? "這張憑證的狀態記在 Sepolia 的 EAS，由平台帳戶代發證者寫入；state 是送出的事件全部上鏈後的狀態，recorded 是已確認的事件。驗證者直接讀鏈（POST /api/v1/verify）"
        : "這張憑證的狀態記在鏈上（EAS 或 ERC-1056），由發證者綁定的帳戶寫入；用 POST /api/v1/verify 讀取目前狀態" }),
    };
  }

  /* Issue a credential; with { ledger: "eas", anchor: true } the platform account records it on chain:
     it is bound as the issuer's status account first (did.json), the credential names it, and an "issued" job is
     queued. The response is then { credential, anchor } (anchor = the job, or the refusal) instead of the VC alone. */
  async function issueWith(org, body, issue) {
    if (body?.anchor !== undefined && typeof body.anchor !== "boolean") throw fail(400, "invalid_request", "anchor 必須是 true 或 false");
    if (!body?.anchor) return mutate(issue);
    if (body.ledger !== "eas") throw fail(400, "invalid_request", "簽發時上鏈（anchor: true）只支援 ledger: \"eas\"：由平台帳戶寫 EAS attestation");
    const vc = await mutate(async () => {
      await relayer.bindAccount(org.id);
      return issue();
    });
    const anchor = await mutate(() => relayer.requestCredential(org.id, vc.id, "issued"))
      .then((r) => r.job, (e) => ({ error: e.error ?? "anchor_failed", error_description: e.message }));
    return { credential: vc, anchor };
  }

  /* What the console may show this caller: its own tenant's data, plus what is public anyway (published passports,
     the certificates they cite, the trust registry, status lists, hosted documents). Private keys never leave. */
  function consoleState(principal) {
    const s = S(), org = principal ? s.orgs[principal.orgId] : null, root = org?.kind === "root";
    const own = (orgId) => root || orgId === org?.id;
    const published = (p) => p?.state === "published";
    const items = Object.fromEntries(Object.entries(s.items).filter(([, i]) => own(s.models[i.gtin]?.orgId) || published(P.Passports.ofItem(i.upi))));
    const models = Object.fromEntries(Object.entries(s.models).filter(([g, m]) => own(m.orgId) || Object.values(items).some((i) => i.gtin === g)));
    const passports = Object.fromEntries(Object.entries(s.passports).filter(([, p]) => items[p.upi]).map(([id, p]) => {
      if (own(s.models[s.items[p.upi].gtin].orgId)) return [id, p];
      return [id, { id, upi: p.upi, state: p.state, versions: p.versions.map(({ version, vcId, signedAt, registrationId }) => ({ version, vcId, restricted: null, signedAt, registrationId })), draft: { attributes: [], certIds: [] } }];
    }));
    const citedByPublished = new Set(Object.values(passports).flatMap((p) => p.versions.map((v) => s.credentials[v.vcId]?.vc?.relatedResource ?? []).flat().map((r) => r.id)));
    const mine = (c) => own(c.issuerOrg) || (org && c.holderOrg === org.id);
    // Public copies of others' credentials leave out the SD-JWT: it carries every disclosure, for the holder only
    const credentials = Object.fromEntries(Object.entries(s.credentials).filter(([id, c]) =>
      mine(c) || c.kind === "accreditation" ||
      (c.kind === "passport" && Object.values(passports).some((p) => p.versions.some((v) => v.vcId === id))) || (c.kind === "iso" && citedByPublished.has(id)))
      .map(([id, c]) => [id, mine(c) ? c : (({ sdJwt, ...rest }) => rest)(c)]));
    const strip = ({ sealed, ...k }) => k;
    return {
      session: principal ? { via: principal.via, role: principal.role, user: principal.user ?? null, org: { id: org.id, name: org.name, kind: org.kind, did: org.did } } : null,
      state: {
        version: s.version, createdAt: s.createdAt,
        orgs: Object.fromEntries(Object.entries(s.orgs).map(([id, o]) => [id, { id, name: o.name, kind: o.kind, did: o.did, resolver: o.resolver, vat: o.vat, ledgerAccounts: o.ledgerAccounts }])),
        kms: Object.fromEntries(Object.entries(s.kms).filter(([, k]) => own(k.orgId)).map(([id, k]) => [id, strip(k)])),
        trust: s.trust, models, items, passports, credentials,
        statusLists: Object.fromEntries(Object.entries(s.statusLists).map(([id, l]) => [id, own(l.orgId) ? { ...l, used: [] } : { id, orgId: l.orgId, purpose: l.purpose, url: l.url, set: l.set, used: [], vc: l.vc, versions: [] }])),
        registry: root ? s.registry : {},
        audit: s.audit.filter((e) => own(e.actor)),
        events: (s.events ?? []).filter((e) => root || (org && (e.signer === org.did || e.did === org.did))),
        anchors: root ? s.anchors ?? [] : [], anchorAccount: s.anchorAccount ?? null, listAnchors: root ? s.listAnchors ?? {} : {},
        ui: { org: org?.id ?? null },
      },
      hosting: Object.fromEntries(P.Hosting.files),
    };
  }

  /* Why a request may not switch accounts without a password, or null when it may */
  function demoSwitchRefusal(req) {
    if (!demoSwitch) return "這台伺服器沒有開放免密碼切換（啟動時給了 --public-url，或不是本機示範）";
    const host = String(req.headers.host ?? "").replace(/:\d+$/, "").toLowerCase();
    if (!LOCAL_HOSTS.has(host)) return "只有用 localhost／127.0.0.1 直接連線時才能免密碼切換";
    if (PROXY_HEADERS.some((h) => req.headers[h] !== undefined)) return "經過代理或 tunnel 的連線不能免密碼切換";
    if (!LOOPBACK.has(req.socket.remoteAddress ?? "")) return "只有本機連線才能免密碼切換";
    return null;
  }
  /* Secrets for the local demo may only be read by a page from this same server: a browser adds Origin /
     Sec-Fetch-Site to cross-origin requests, and the response carries no CORS header either */
  function sameOriginRefusal(req) {
    const origin = req.headers.origin, site = req.headers["sec-fetch-site"];
    if (origin !== undefined && origin !== `http://${req.headers.host}`) return "只有這台後端自己提供的頁面能讀取示範金鑰";
    if (site !== undefined && site !== "same-origin" && site !== "none") return "只有這台後端自己提供的頁面能讀取示範金鑰";
    return null;
  }

  /* ---------- routes ---------- */
  // [method, pattern, handler(ctx), { auth: true | "editor" | "admin", status }]; auth true = any signed-in role
  const routes = [
    ["GET", /^\/$/, ({ req, res }) => {
      if (/text\/html/.test(req.headers.accept ?? "")) { res.writeHead(302, { Location: "/platform/" }); res.end(); return undefined; }
      return { name: "DPP 平台 API（示範）", console: `${publicUrl}/platform/`, openapi: `${publicUrl}/api/v1/openapi.json`,
        passports: Object.values(S().items).filter((i) => P.Passports.latest(P.Passports.ofItem(i.upi))).map(linkOf) };
    }],
    ["GET", /^\/platform\/?$/, ({ res }) => { res.writeHead(302, { Location: "/platform/index.html" }); res.end(); return undefined; }],
    ["GET", /^\/api\/v1\/health$/, () => ({ ok: true, version: P.VcEngine.version, tenants: Object.keys(S().orgs).length, passports: Object.keys(S().passports).length })],
    ["GET", /^\/api\/v1\/openapi\.json$/, () => openapi(publicUrl)],

    // ---------- public ----------
    ["GET", /^\/01\/(?<gtin>\d{13,14})(?:\/10\/[^/]+)?\/21\/(?<serial>[^/]+)$/, async ({ params, req, res }) => {
      const b = bundleOf(itemByPath(params.gtin, decodeURIComponent(params.serial)));
      const out = await P.DppEngine.resolve(b, { role: "public", accept: req.headers.accept ?? "", userAgent: req.headers["user-agent"] ?? "" });
      res.writeHead(200, { "Content-Type": out.contentType === "text/html" ? "text/html; charset=utf-8" : "application/json; charset=utf-8",
        "Access-Control-Allow-Origin": "*", Vary: "Accept, User-Agent", ...SECURITY_HEADERS,
        Link: `<${publicUrl}/api/v1/passports/${b.item.gtin}/${encodeURIComponent(b.item.serial)}>; rel="alternate"; type="application/json"` });
      res.end(out.contentType === "text/html" ? out.body : JSON.stringify(out.body));
      return undefined;
    }],
    ["GET", /^\/api\/v1\/passports\/(?<gtin>\d{13,14})\/(?<serial>[^/]+)$/, async ({ params }) => {
      const b = bundleOf(itemByPath(params.gtin, decodeURIComponent(params.serial)));
      const restrictedTiers = b.restricted ? Object.keys((await P.VcEngine.sdJwt.claims(b.restricted)).claims.tiers ?? {}) : [];
      return { link: linkOf(b.item), version: b.version.version, registrationId: b.version.registrationId, restrictedTiers, passport: b.passport };
    }],
    ["POST", /^\/api\/v1\/verify$/, async ({ body }) => {
      if (!body?.credential) throw fail(400, "invalid_request", "請在 credential 放一份 VC（JSON）或 SD-JWT（字串）");
      return P.Verify.credential(body.credential);
    }],
    ["GET", /^\/api\/v1\/hosted$/, ({ url }) => {
      const doc = P.Hosting.get(url.searchParams.get("url") ?? "");
      if (!doc) throw fail(404, "not_found", "平台沒有代管這個網址");
      return doc;
    }],
    ["POST", /^\/api\/v1\/access-requests$/, () => P.Access.request()],
    ["POST", /^\/api\/v1\/passports\/(?<gtin>\d{13,14})\/(?<serial>[^/]+)\/access$/, async ({ params, body }) => {
      const item = itemByPath(params.gtin, decodeURIComponent(params.serial));
      if (!body?.presentation) throw fail(400, "invalid_request", "請在 presentation 放一份 VP（JSON）或 SD-JWT 出示（字串）");
      const r = await mutate(() => P.Access.exchange(body.presentation, item.upi));
      if (!r.ok) throw Object.assign(fail(403, r.errors?.[0] ?? "access_denied", r.steps.find((s) => !s.ok)?.detail), { extra: { steps: r.steps, errors: r.errors } });
      return { role: r.role, tiers: P.POLICY.tiers[r.role], steps: r.steps, restricted: r.restricted, disclosed: r.disclosed, presented: r.presented };
    }],
    ["GET", /^\/api\/v1\/console\/state$/, ({ principal }) => consoleState(principal), { auth: "optional" }],

    // ---------- sessions ----------
    ["POST", /^\/api\/v1\/session$/, ({ req, res, body }) => {
      const retry = loginLimited("login:" + (req.socket.remoteAddress ?? ""));
      if (retry) throw Object.assign(fail(429, "rate_limited", `登入嘗試太多次，${retry} 秒後再試`), { headers: { "Retry-After": String(retry) } });
      const r = auth.login(body?.email, body?.password);
      if (!r) throw fail(401, "invalid_credentials", "email 或密碼不正確");
      const org = S().orgs[r.user.orgId];
      json(res, 200, { user: r.user, org: { id: org.id, name: org.name, kind: org.kind, did: org.did } },
        { "Set-Cookie": `dpp_sid=${r.sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${8 * 3600}${secureCookie ? "; Secure" : ""}` });
      return undefined;
    }],
    ["GET", /^\/api\/v1\/session$/, ({ principal }) => ({ via: principal.via, role: principal.role, user: principal.user ?? null, org: S().orgs[principal.orgId] && (({ id, name, kind, did }) => ({ id, name, kind, did }))(S().orgs[principal.orgId]) }), { auth: true }],
    ["DELETE", /^\/api\/v1\/session$/, ({ req, res }) => {
      auth.logout(cookieOf(req, "dpp_sid"));
      json(res, 200, { ok: true }, { "Set-Cookie": `dpp_sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${secureCookie ? "; Secure" : ""}` });
      return undefined;
    }],
    ["POST", /^\/api\/v1\/session\/password$/, ({ principal, body }) => {
      if (principal.via !== "session") throw fail(400, "invalid_request", "請用帳號登入後再改密碼");
      auth.changePassword(principal.user.email, body?.current, body?.next);
      return { ok: true };
    }, { auth: true }],

    // ---------- local demo: switch accounts without a password (gated by demoSwitchRefusal) ----------
    ["GET", /^\/api\/v1\/demo\/accounts$/, ({ req }) => {
      const refusal = demoSwitchRefusal(req);
      if (refusal) throw fail(403, "demo_switch_disabled", refusal);
      return { accounts: auth.demoAccounts().map((u) => ({ ...u, orgName: S().orgs[u.orgId]?.name, kind: S().orgs[u.orgId]?.kind })) };
    }],
    // The demo tenants' API keys from api-keys.local.json, so handoff/status-chain/demo.html can fill them in
    ["GET", /^\/api\/v1\/demo\/api-keys$/, ({ req, res }) => {
      const refusal = demoSwitchRefusal(req) ?? sameOriginRefusal(req);
      if (refusal) throw fail(403, "demo_switch_disabled", refusal);
      json(res, 200, { keys: auth.demoKeys() }); // deliberately without CORS
      return undefined;
    }],
    ["POST", /^\/api\/v1\/demo\/switch$/, ({ req, res, body }) => {
      const refusal = demoSwitchRefusal(req);
      if (refusal) throw fail(403, "demo_switch_disabled", refusal);
      // JSON only, so another site can't log a visitor into a demo account with a plain form
      if (!(req.headers["content-type"] ?? "").startsWith("application/json")) throw fail(415, "unsupported_media_type", "請求必須是 application/json");
      const email = String(body?.email ?? "").trim().toLowerCase();
      if (!auth.demoAccounts().some((u) => u.email === email)) throw fail(403, "not_a_demo_account", "只能切換成示範帳號（demo-users.local.json 裡的帳號）");
      const r = auth.sessionFor(email);
      const org = S().orgs[r.user.orgId];
      json(res, 200, { user: r.user, org: { id: org.id, name: org.name, kind: org.kind, did: org.did } },
        { "Set-Cookie": `dpp_sid=${r.sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${8 * 3600}${secureCookie ? "; Secure" : ""}` });
      return undefined;
    }],

    // ---------- tenant: identity and settings ----------
    ["GET", /^\/api\/v1\/me$/, ({ org, principal }) => ({ id: org.id, name: org.name, kind: org.kind, did: org.did, role: principal.role, via: principal.via }), { auth: true }],
    ["GET", /^\/api\/v1\/members$/, ({ org }) => auth.members(org.id), { auth: "admin" }],
    ["POST", /^\/api\/v1\/members$/, ({ org, body }) => auth.addMember(org.id, body), { auth: "admin", status: 201 }],
    ["DELETE", /^\/api\/v1\/members\/(?<email>[^/]+)$/, ({ org, params, principal }) => { auth.removeMember(org.id, decodeURIComponent(params.email), principal.user?.email); return { ok: true }; }, { auth: "admin" }],
    ["GET", /^\/api\/v1\/api-keys$/, ({ org }) => auth.keys(org.id), { auth: "admin" }],
    ["POST", /^\/api\/v1\/api-keys$/, ({ org, body }) => auth.createKey(org.id, body?.label), { auth: "admin", status: 201 }],
    ["DELETE", /^\/api\/v1\/api-keys\/(?<id>[\w-]+)$/, ({ org, params }) => auth.revokeKey(org.id, params.id), { auth: "admin" }],

    // ---------- tenant: products and passports ----------
    ["GET", /^\/api\/v1\/products$/, ({ org }) => P.Catalog.itemsOf(org.id).map(productRow), { auth: true }],
    ["POST", /^\/api\/v1\/models$/, ({ org, body }) => mutate(() => {
      requireKind(org, "brand", "只有品牌商能建立產品");
      return P.Catalog.addModel(org.id, body ?? {});
    }), { auth: "editor", status: 201 }],
    ["POST", /^\/api\/v1\/items$/, ({ org, body }) => mutate(async () => {
      requireKind(org, "brand", "只有品牌商能建立單品");
      return productRow(await P.Catalog.addItem(org.id, { ...body, gtin: P.DppEngine.gs1.gtin14(body?.gtin) }));
    }), { auth: "editor", status: 201 }],
    ["GET", /^\/api\/v1\/passports\/(?<id>pp-[\w-]+)$/, ({ org, params }) => ownPassport(org, params.id), { auth: true }],
    ["PUT", /^\/api\/v1\/passports\/(?<id>pp-[\w-]+)\/draft$/, ({ org, params, body }) => mutate(() => {
      const p = ownPassport(org, params.id);
      if (!Array.isArray(body?.attributes)) throw fail(400, "invalid_request", "attributes 必須是陣列");
      P.Passports.saveDraft(p.id, { attributes: body.attributes, certIds: body.certIds ?? p.draft.certIds });
      return p;
    }), { auth: "editor" }],
    ["POST", /^\/api\/v1\/passports\/(?<id>pp-[\w-]+)\/publish$/, ({ org, params }) => mutate(async () => {
      const p = ownPassport(org, params.id);
      const vc = await P.Passports.publish(p.id);
      return { version: P.Passports.latest(p).version, link: linkOf(S().items[p.upi]), passport: vc };
    }), { auth: "editor", status: 201 }],
    ["POST", /^\/api\/v1\/imports$/, ({ org, body }) => mutate(async () => {
      requireKind(org, "brand", "只有品牌商能匯入產品資料");
      const m = P.DppEngine.fromErp({ adapter: body?.adapter ?? "json", input: body?.input, mapping: body?.mapping, category: body?.category });
      const { gtin, serial, name, category, facility, madeOn } = m.product;
      if (!gtin || !serial) throw fail(400, "invalid_request", "匯入資料缺 GTIN 或序號");
      const model = S().models[gtin];
      if (model && model.orgId !== org.id) throw fail(409, "conflict", "這個 GTIN 屬於另一個組織");
      if (!model) P.Catalog.addModel(org.id, { gtin, name, category });
      const item = await P.Catalog.addItem(org.id, { gtin, serial, facility, madeOn });
      const p = P.Passports.ofItem(item.upi);
      P.Passports.saveDraft(p.id, { attributes: m.attributes, certIds: body?.certIds ?? [] });
      const published = body?.publish ? await P.Passports.publish(p.id) : null;
      return { product: productRow(item), passportId: p.id, missing: m.missing, unmapped: m.unmapped, published: !!published };
    }), { auth: "editor", status: 201 }],

    // ---------- tenant: status management (handoff/status-chain/openapi.json) ----------
    ["GET", /^\/api\/v1\/credentials\/status$/, ({ org, url }) => statusView(credentialFor(org, url.searchParams.get("credential_id"))), { auth: true }],
    ["POST", /^\/api\/v1\/credentials\/transition$/, async ({ org, body }) => {
      const t = TRANSITIONS[body?.action];
      if (typeof body?.credential_id !== "string" || !t) throw fail(400, "invalid_request", "需要 credential_id 與 action（suspend／reinstate／revoke）");
      if (body.anchor !== undefined && typeof body.anchor !== "boolean") throw fail(400, "invalid_request", "anchor 必須是 true 或 false");
      const out = await mutate(async () => {
        const rec = credentialFor(org, body.credential_id);
        if (rec.issuerOrg !== org.id) throw fail(403, "forbidden", "只有發證者能改這張憑證的狀態");
        if (P.ChainStatus.kind(rec.vc) && relayer.recordsHere(rec.vc)) { // on chain, written by the platform account
          const from = relayer.intent(rec.vc.id);
          if (from === "unrecorded") throw fail(409, "not_on_chain", "這張憑證的簽發紀錄還沒上鏈；先補送（POST /api/v1/chain/anchors {kind: \"credential\", credential_id, action: \"issued\"}）");
          if (from === "revoked") throw fail(409, "already_revoked", "這張憑證已經撤銷；撤銷不能還原");
          if (!t.from.includes(from)) throw fail(409, "invalid_transition", `目前狀態是 ${from}，不能 ${body.action}`);
          const { job } = await relayer.requestCredential(org.id, rec.vc.id, t.event);
          return { previous_state: from, ...(await statusView(rec)), anchor: job };
        }
        if (P.ChainStatus.kind(rec.vc)) throw fail(409, "chain_status", "這張憑證的狀態記在鏈上，要由發證者綁定的帳戶送交易（POST /api/v1/credentials/{id}/chain）");
        const from = P.Issuance.statusOf(rec.vc);
        if (from === "revoked") throw fail(409, "already_revoked", "這張憑證已經撤銷；撤銷不能還原");
        if (!t.from.includes(from)) throw fail(409, "invalid_transition", `目前狀態是 ${from}，不能 ${body.action}`);
        if (!P.Issuance.entries(rec.vc).some((e) => e.statusPurpose === t.purpose)) throw fail(409, "invalid_transition", `這張憑證沒有 ${t.purpose} 狀態欄位，不能 ${body.action}`);
        await P.Issuance.setStatus(rec.vc.id, t.purpose, t.on);
        return { previous_state: from, ...(await statusView(rec)) };
      });
      if (out.anchor) return out; // on-chain credential: the job is the change itself
      // Anchoring is optional and asynchronous: the change already took effect; a refused anchor request is reported, not fatal
      const anchor = body.anchor ? await relayer.request(org.id, "status-lists").then((r) => r.job, (e) => ({ error: e.error ?? "anchor_failed", error_description: e.message })) : null;
      return { ...out, anchor };
    }, { auth: "editor", idempotent: true }],

    // ---------- tenant: on-chain anchoring by the platform's account (server/platform/chain.mjs) ----------
    ["GET", /^\/api\/v1\/chain\/account$/, () => relayer.account(), { auth: true }],
    ["POST", /^\/api\/v1\/chain\/anchors$/, async ({ org, body }) => (body?.kind === "credential"
      ? await mutate(() => relayer.requestCredential(org.id, body.credential_id, body.action ?? "issued"))
      : await relayer.request(org.id, body?.kind)).job, { auth: "editor", status: 202, idempotent: true }],
    ["GET", /^\/api\/v1\/chain\/anchors$/, ({ org }) => ({ jobs: relayer.list(org.id) }), { auth: true }],
    ["GET", /^\/api\/v1\/chain\/anchors\/(?<id>[\w-]+)$/, ({ org, params }) => {
      const job = relayer.get(org.id, params.id);
      if (!job) throw fail(404, "not_found", "找不到這個上鏈工作");
      return job;
    }, { auth: true }],

    // ---------- tenant: credentials and keys ----------
    ["GET", /^\/api\/v1\/credentials$/, ({ org }) => Object.values(S().credentials)
      .filter((c) => c.issuerOrg === org.id || c.holderOrg === org.id)
      .map((c) => ({ id: c.vc.id, kind: c.kind, issued: c.issuerOrg === org.id, status: P.Issuance.statusOf(c.vc), type: [].concat(c.vc.type).at(-1) })), { auth: true }],
    ["POST", /^\/api\/v1\/credentials\/iso$/, ({ org, body }) => issueWith(org, body, () => {
      requireKind(org, "cb", "只有驗證機構能簽發 ISO 證書");
      if (!S().orgs[body?.holder]) throw fail(400, "invalid_request", "找不到持有人（holder）");
      return P.Issuance.issueIso(org.id, body.holder, body); // body.ledger: "list" (default) | "eas" | "erc1056"
    }), { auth: "editor", status: 201 }],
    ["POST", /^\/api\/v1\/credentials\/repairer$/, ({ org, body }) => issueWith(org, body, () => {
      requireKind(org, "brand", "只有品牌商能授權維修商");
      if (S().orgs[body?.holder]?.kind !== "repairer") throw fail(400, "invalid_request", "holder 必須是維修商");
      return P.Issuance.issueRepairer(org.id, body.holder, { scope: body.scope, ledger: body.ledger });
    }), { auth: "editor", status: 201 }],
    // On-chain status: the org publishes an Ethereum account (with the account's signed consent) in its did.json
    ["POST", /^\/api\/v1\/ledger-accounts$/, ({ org, body }) => mutate(async () => {
      if (!/^0x[0-9a-fA-F]{40}$/.test(body?.address ?? "") || typeof body?.signature !== "string") throw fail(400, "invalid_request", "需要 address 與 signature（帳戶對同意書的 personal_sign）");
      try {
        return await P.ChainStatus.bind(org.id, body.address, body.signature);
      } catch (e) {
        throw fail(400, "invalid_signature", e.message);
      }
    }), { auth: "admin", status: 201 }],
    // The issuer's browser sent a status transaction with MetaMask; the server reads the chain back and logs it
    ["POST", /^\/api\/v1\/credentials\/(?<id>.+)\/chain$/, ({ org, params, body }) => mutate(async () => {
      const rec = S().credentials[decodeURIComponent(params.id)];
      if (!rec) throw fail(404, "not_found", "找不到這張憑證");
      if (rec.issuerOrg !== org.id) throw fail(403, "forbidden", "只有發證者能登記這張憑證的鏈上紀錄");
      if (!P.ChainStatus.kind(rec.vc)) throw fail(409, "conflict", "這張憑證的狀態不是記在鏈上");
      const action = body?.action, field = { issued: "issued", suspended: "suspended", revoked: "revoked" }[action];
      if (!["issued", "suspended", "reinstated", "revoked"].includes(action) || !/^0x[0-9a-f]{64}$/i.test(body?.tx ?? "")) {
        throw fail(400, "invalid_request", "需要 action（issued／suspended／reinstated／revoked）與 tx");
      }
      let note;
      try {
        const st = await P.ChainStatus.state(rec.vc);
        const seen = action === "reinstated" ? !st.suspended && st.reinstated : !!st[field];
        if (!seen) throw fail(409, "not_on_chain", "鏈上還讀不到這筆紀錄（交易可能還沒確認），請稍後再登記");
        note = "，伺服器已核對鏈上";
      } catch (e) {
        if (e.status) throw e;
        note = `，伺服器讀不到鏈：${e.message}`;
      }
      return P.ChainStatus.log(rec.vc.id, action, body.tx, note);
    }), { auth: "editor", status: 201 }],
    ["POST", /^\/api\/v1\/credentials\/(?<id>.+)\/status$/, ({ org, params, body }) => mutate(async () => {
      const rec = S().credentials[decodeURIComponent(params.id)];
      if (!rec) throw fail(404, "not_found", "找不到這張憑證");
      if (rec.issuerOrg !== org.id) throw fail(403, "forbidden", "只有發證者能改這張憑證的狀態");
      if (!["revocation", "suspension"].includes(body?.purpose) || typeof body?.on !== "boolean") throw fail(400, "invalid_request", "需要 purpose（revocation／suspension）與 on（true／false）");
      await P.Issuance.setStatus(rec.vc.id, body.purpose, body.on);
      return { id: rec.vc.id, status: P.Issuance.statusOf(rec.vc) };
    }), { auth: "editor" }],
    ["POST", /^\/api\/v1\/keys\/rotate$/, ({ org }) => mutate(async () => {
      const k = await P.DidService.rotate(org.id);
      return { id: k.id, state: k.state, publicKeyMultibase: k.publicKeyMultibase };
    }), { auth: "admin", status: 201 }],
    ["POST", /^\/api\/v1\/keys\/(?<id>.+)\/revoke$/, ({ org, params }) => mutate(async () => {
      const k = S().kms[decodeURIComponent(params.id)];
      if (!k || k.orgId !== org.id) throw fail(404, "not_found", "找不到這把金鑰");
      if (k.state === "revoked") throw fail(409, "conflict", "這把金鑰已經撤銷");
      await P.DidService.revoke(k.id);
      return { id: k.id, state: k.state };
    }), { auth: "admin" }],
    // The tenant's custodial wallet: sign a VP with the platform-held key, answering a verifier's challenge.
    // format "dc+sd-jwt": one credential's SD-JWT with only `disclose` revealed, plus a KB-JWT
    ["POST", /^\/api\/v1\/wallet\/presentations$/, ({ org, body }) => mutate(() => {
      if (!body?.challenge || !body?.domain) throw fail(400, "invalid_request", "需要 challenge 與 domain（先向驗證者要 access-request）");
      if (body.format === "dc+sd-jwt") {
        const rec = S().credentials[body.credential];
        if (!rec || rec.holderOrg !== org.id || !rec.sdJwt) throw fail(400, "invalid_request", "錢包裡沒有這張憑證的 SD-JWT 版本（credential 放憑證 id）");
        if (!Array.isArray(body.disclose) || !body.disclose.every((x) => typeof x === "string")) throw fail(400, "invalid_request", "disclose 必須是要揭露的欄位名稱陣列");
        return P.Access.present(org.id, { challenge: body.challenge, domain: body.domain }, [rec.vc.id], { format: "dc+sd-jwt", disclose: body.disclose });
      }
      const held = P.Issuance.heldBy(org.id).filter((c) => (!body.types || body.types.includes([].concat(c.vc.type).at(-1))) && (!body.credentials || body.credentials.includes(c.vc.id)));
      if (!held.length) throw fail(400, "invalid_request", "錢包裡沒有符合的憑證");
      return P.Access.present(org.id, { challenge: body.challenge, domain: body.domain }, held.map((c) => c.vc.id));
    }), { auth: "editor", status: 201 }],
    ["GET", /^\/api\/v1\/events$/, ({ org }) => (org.kind === "root" ? P.Events.log() : P.Events.log().filter((e) => e.signer === org.did || e.did === org.did)), { auth: true }],
    ["GET", /^\/api\/v1\/audit$/, async ({ org }) => ({
      entries: S().audit.filter((e) => org.kind === "root" || e.actor === org.id),
      ...(org.kind === "root" && { chain: await P.Audit.verify() }),
    }), { auth: true }],
    // On-chain anchoring: the operator's browser wallet attests; the server checks the attestation on chain and records it
    ["POST", /^\/api\/v1\/anchors$/, ({ org, body }) => mutate(() => {
      requireKind(org, "root", "只有平台營運能登記錨定");
      if (!/^0x[0-9a-f]{64}$/i.test(body?.uid ?? "")) throw fail(400, "invalid_request", "需要 attestation uid");
      return P.Anchor.accept(body.uid, { tx: body.tx, block: body.block });
    }), { auth: "admin", status: 201 }],
    ["POST", /^\/api\/v1\/status-anchors$/, ({ org, body }) => mutate(async () => {
      requireKind(org, "root", "只有平台營運能登記錨定");
      if (!Array.isArray(body?.uids) || !body.uids.every((u) => /^0x[0-9a-f]{64}$/i.test(u))) throw fail(400, "invalid_request", "需要 attestation uid 清單");
      return { accepted: await P.StatusLedger.accept(body.uids, { tx: body.tx, block: body.block }) };
    }), { auth: "admin", status: 201 }],
    ["POST", /^\/api\/v1\/admin\/backups$/, ({ org }) => {
      requireKind(org, "root", "只有平台營運能呼叫");
      return { backup: store.snapshot(), backups: store.backups().length, archived: store.archived().length };
    }, { auth: "editor", status: 201 }],
  ];

  async function readBody(req) {
    let data = "";
    for await (const chunk of req) {
      data += chunk;
      if (data.length > 2e6) throw fail(413, "too_large", "請求內容太大");
    }
    if (!data) return null;
    try { return JSON.parse(data); } catch { throw fail(400, "invalid_json", "請求內容不是 JSON"); }
  }

  function principalOf(req) {
    const key = /^Bearer\s+(\S+)$/.exec(req.headers.authorization ?? "")?.[1];
    if (key) return auth.apiKey(key) ?? false; // false: a key was sent but it's not valid
    return auth.session(cookieOf(req, "dpp_sid"));
  }

  async function handler(req, res) {
    try {
      const url = new URL(req.url, publicUrl);
      if (req.method === "OPTIONS") {
        res.writeHead(204, { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE", "Access-Control-Allow-Headers": "Content-Type, Authorization, Idempotency-Key", "Access-Control-Max-Age": "600" });
        return res.end();
      }
      const principal = principalOf(req);
      const retry = limited(principal ? `${principal.via}:${principal.keyId ?? principal.user?.email}` : "ip:" + (req.socket.remoteAddress ?? ""));
      if (retry) return json(res, 429, { error: "rate_limited", error_description: `請求太頻繁，${retry} 秒後再試` }, { ...CORS, "Retry-After": String(retry) });

      if (req.method === "GET" && STATIC.test(url.pathname)) {
        const file = path.join(ROOT, url.pathname);
        res.writeHead(200, { "Content-Type": TYPES[path.extname(file)], "Cache-Control": "no-cache", ...SECURITY_HEADERS });
        return res.end(fs.readFileSync(file));
      }

      for (const [method, re, fn, opts = {}] of routes) {
        const m = re.exec(url.pathname);
        if (!m || req.method !== method) continue;
        let org = null;
        if (opts.auth && opts.auth !== "optional") {
          if (!principal) throw fail(401, "unauthorized", "請先登入，或附上有效的 API 金鑰（Authorization: Bearer <key>）");
          org = S().orgs[principal.orgId];
          const min = opts.auth === true ? "viewer" : opts.auth;
          if (!roleAtLeast(principal.role, min)) throw fail(403, "forbidden", `這個動作需要「${min}」以上的角色，你的角色是「${principal.role}」`);
        }
        // POST/PUT are the methods a cross-site form can send; DELETE and PUT also need a CORS preflight anyway
        if (principal?.via === "session" && (method === "POST" || method === "PUT") && !(req.headers["content-type"] ?? "").startsWith("application/json")) {
          throw fail(415, "unsupported_media_type", "用登入狀態修改資料時，請求必須是 application/json");
        }
        const ct = req.headers["content-type"];
        if (["POST", "PUT"].includes(method) && ct && !ct.startsWith("application/json")) throw fail(415, "unsupported_media_type", "這個 API 只接受 application/json");
        const body = ["POST", "PUT"].includes(method) ? await readBody(req) : null;
        const cors = CORS;
        const ctx = { req, res, url, params: m.groups ?? {}, body, org, principal: principal || null };
        if (opts.idempotent) {
          const key = req.headers["idempotency-key"];
          if (!key || !IDEMPOTENCY_KEY.test(key)) throw fail(400, "idempotency_key_required", "這個 API 需要 Idempotency-Key 標頭：8–128 個可見 ASCII 字元，每個操作一把，重試時沿用同一把和同樣的內容");
          const fp = idem.fingerprint(method, url.pathname + url.search, body);
          const started = idem.begin(principal.orgId, key, fp);
          if (started.replay) return json(res, started.replay.status, started.replay.body, { ...cors, "Idempotent-Replayed": "true" });
          if (started.conflict) {
            throw fail(409, started.conflict, started.conflict === "idempotency_conflict"
              ? "這把 Idempotency-Key 已經用在內容不同的請求上；新的操作請用新的 key"
              : "同一把 Idempotency-Key 的請求還在處理中，稍後用同一把 key 和同樣內容重試");
          }
          let out;
          try {
            out = await fn(ctx);
          } catch (e) {
            idem.finish(principal.orgId, key, fp, null);
            throw e;
          }
          idem.finish(principal.orgId, key, fp, { status: opts.status ?? 200, body: out });
          return json(res, opts.status ?? 200, out, cors);
        }
        const out = await fn(ctx);
        if (out !== undefined) json(res, opts.status ?? 200, out, cors);
        return;
      }
      throw fail(404, "not_found", "沒有這個 API");
    } catch (e) {
      const status = e.status ?? (/已經存在/.test(e.message) ? 409 : /找不到/.test(e.message) ? 404 : 400);
      if (status >= 500) console.error(e);
      json(res, status, { error: e.error ?? (status === 409 ? "conflict" : status === 404 ? "not_found" : "invalid_request"), error_description: e.message, ...e.extra }, { ...CORS, ...e.headers });
    }
  }

  return { publicUrl, store, P, handler, mutate, freshKeys: auth.freshKeys, freshUsers: auth.freshUsers, auth, demoSwitch, relayer };
}

/* A machine-readable description of the API (OpenAPI 3.1, summaries only) */
function openapi(publicUrl) {
  const op = (summary, auth = false) => ({ summary, ...(auth && { security: [{ apiKey: [] }, { session: [] }] }) });
  return {
    openapi: "3.1.0",
    info: { title: "DPP 平台 API（示範）", version: "1.2.0", description: "數位產品護照：GS1 Digital Link 查詢、分級存取、租戶管理。" },
    servers: [{ url: publicUrl }],
    components: { securitySchemes: {
      apiKey: { type: "http", scheme: "bearer", description: "租戶 API 金鑰（系統對接）" },
      idempotencyKey: { type: "apiKey", in: "header", name: "Idempotency-Key", description: "transition 與 chain/anchors 必填；重試沿用同一把與同樣內容（完整合約：handoff/status-chain/openapi.json）" },
      session: { type: "apiKey", in: "cookie", name: "dpp_sid", description: "登入後的 session（主控台）" },
    } },
    paths: {
      "/01/{gtin}/21/{serial}": { get: op("GS1 Digital Link resolver：依 Accept／User-Agent 回傳 HTML 或公開護照 JSON") },
      "/api/v1/passports/{gtin}/{serial}": { get: op("公開護照（VC）與版本資訊") },
      "/api/v1/passports/{gtin}/{serial}/access": { post: op("出示 VP 或 SD-JWT 取得受限欄位（合作夥伴、主管機關）；回傳只揭露可讀層級的受限 SD-JWT") },
      "/api/v1/access-requests": { post: op("取得一次性 challenge 與 domain") },
      "/api/v1/verify": { post: op("驗證任何一張 VC：簽章、信任鏈、狀態、有效期") },
      "/api/v1/hosted": { get: op("平台代管的 did.json 與狀態清單（?url=）") },
      "/api/v1/health": { get: op("服務狀態") },
      "/api/v1/console/state": { get: op("主控台資料：登入者能看的租戶資料＋公開資料（不含私鑰）") },
      "/api/v1/session": { post: op("登入（email、密碼）"), get: op("目前的登入者", true), delete: op("登出", true) },
      "/api/v1/session/password": { post: op("修改密碼", true) },
      "/api/v1/demo/accounts": { get: op("本機示範：可免密碼切換的示範帳號（只在本機直接連線時開放）") },
      "/api/v1/demo/api-keys": { get: op("本機示範：示範租戶仍有效的 API 金鑰（只在本機直接連線、同源頁面時開放，沒有 CORS）") },
      "/api/v1/demo/switch": { post: op("本機示範：免密碼切換成示範帳號（只在本機直接連線時開放）") },
      "/api/v1/me": { get: op("目前的租戶與角色", true) },
      "/api/v1/members": { get: op("成員（管理員）", true), post: op("新增成員（管理員；回傳一次性密碼）", true) },
      "/api/v1/members/{email}": { delete: op("移除成員（管理員）", true) },
      "/api/v1/api-keys": { get: op("API 金鑰（管理員）", true), post: op("建立 API 金鑰（管理員；金鑰只顯示一次）", true) },
      "/api/v1/api-keys/{id}": { delete: op("撤銷 API 金鑰（管理員）", true) },
      "/api/v1/products": { get: op("租戶的單品與護照狀態", true) },
      "/api/v1/models": { post: op("建立產品型號（GTIN）", true) },
      "/api/v1/items": { post: op("建立單品（序號），同時建立護照草稿", true) },
      "/api/v1/imports": { post: op("ERP 匯入：轉接器＋欄位對應表 → 單品與護照草稿（可直接發布）", true) },
      "/api/v1/passports/{id}": { get: op("護照草稿與版本", true) },
      "/api/v1/passports/{id}/draft": { put: op("更新護照草稿欄位", true) },
      "/api/v1/passports/{id}/publish": { post: op("簽發新版本護照", true) },
      "/api/v1/credentials": { get: op("租戶簽發或持有的憑證", true) },
      "/api/v1/credentials/iso": { post: op("簽發 ISO 證書（驗證機構）；ledger: \"eas\" 加 anchor: true 時由平台帳戶把簽發紀錄寫上 Sepolia，回應改為 { credential, anchor }", true) },
      "/api/v1/credentials/repairer": { post: op("授權維修商（品牌商）", true) },
      "/api/v1/credentials/status": { get: op("一張憑證的狀態、所在的狀態清單與它的錨定情形（?credential_id=；發證者或持有人）", true) },
      "/api/v1/credentials/transition": { post: op("暫停、恢復、撤銷（只有發證者；撤銷不可逆；需要 Idempotency-Key；anchor: true 會排入上鏈）", true) },
      "/api/v1/chain/account": { get: op("平台送上鏈交易的以太坊帳戶、餘額、是否可用", true) },
      "/api/v1/chain/anchors": { post: op("建立上鏈工作（status-lists／audit-head），回 202；需要 Idempotency-Key", true), get: op("上鏈工作列表", true) },
      "/api/v1/chain/anchors/{id}": { get: op("上鏈工作狀態：queued → submitted → confirmed／failed，含交易與 attestation", true) },
      "/api/v1/credentials/{id}/status": { post: op("撤銷、暫停、恢復（只有發證者，狀態清單）", true) },
      "/api/v1/credentials/{id}/chain": { post: op("登記一筆已送出的鏈上狀態交易（伺服器讀鏈核對後記入稽核）", true) },
      "/api/v1/ledger-accounts": { post: op("綁定寫鏈上狀態的以太坊帳戶（附帳戶簽的同意書），公布在 did.json（管理員）", true) },
      "/api/v1/keys/rotate": { post: op("輪替簽章金鑰（管理員）", true) },
      "/api/v1/keys/{id}/revoke": { post: op("撤銷簽章金鑰（管理員）", true) },
      "/api/v1/wallet/presentations": { post: op("用平台代管的金鑰簽 VP，或出示 SD-JWT 只揭露選定欄位（回應 challenge）", true) },
      "/api/v1/events": { get: op("事件通知紀錄", true) },
      "/api/v1/audit": { get: op("稽核紀錄（平台營運另含雜湊鏈驗證）", true) },
      "/api/v1/admin/backups": { post: op("立即備份（平台營運）", true) },
      "/api/v1/anchors": { post: op("登記稽核鏈頭錨定：伺服器到鏈上核對 attestation 後才記錄（平台營運）", true) },
      "/api/v1/status-anchors": { post: op("登記狀態清單錨定：伺服器到鏈上逐筆核對（平台營運）", true) },
    },
  };
}
