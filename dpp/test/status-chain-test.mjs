/* Contract test of the status management and anchoring API (handoff/status-chain/): the same scenario runs through
   the handoff client against the offline mock and against the real platform backend, whose chain is the in-memory
   EAS (test/fake-eas.js), so nothing touches Sepolia. Then the backend-only checks: the attestations are read back and
   used by verification, the anchoring account is published, jobs and idempotency survive a restart, an account
   without ETH fails the job, a foreign anchoring account is refused. Also checks the handoff checksums.
   Run: npm run test:status-chain   (offline) */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import http from "node:http";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import { ethers } from "ethers";
import { createPlatformApi } from "../server/platform/api.mjs";
import { createMockServer } from "../handoff/status-chain/mock-server.mjs";
import { DppStatusChainClient, DppApiError, newKey } from "../handoff/status-chain/client.mjs";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const HANDOFF = path.join(ROOT, "handoff", "status-chain");
let passed = 0, failed = 0;
const ok = (cond, msg, detail = "") => { if (cond) { passed++; console.log("  ✓", msg); } else { failed++; console.log("  ✗", msg, detail); } };
const section = (t) => console.log(`\n[${t}]`);
async function expectErr(fn, status, code, msg) {
  try {
    await fn();
    ok(false, msg, "（沒有出錯）");
  } catch (e) {
    ok(e instanceof DppApiError && e.status === status && e.code === code, msg, `${e.status} ${e.code} ${e.message}`);
  }
}
const listen = (server) => new Promise((r) => server.listen(0, "127.0.0.1", () => r(server.address().port)));

/* ---------- the shared scenario ---------- */
async function runContract(label, { base, tokens }) {
  const C = (t) => new DppStatusChainClient(base, t);
  const issuer = C(tokens.issuer), holder = C(tokens.holder), operator = C(tokens.operator);
  const raw = async (method, p, { token = tokens.issuer, body, key } = {}) => {
    const r = await fetch(base + p, { method, headers: { Authorization: `Bearer ${token}`, ...(body && { "Content-Type": "application/json" }), ...(key && { "Idempotency-Key": key }) }, body: body && JSON.stringify(body) });
    return { status: r.status, body: await r.json().catch(() => null) };
  };
  const wait = (c, id) => c.waitForAnchor(id, { intervalMs: 40, timeoutMs: 15000 });

  section(`${label}：狀態管理`);
  const list = await issuer.credentials();
  const c = list.find((x) => x.issued && x.status === "active" && /IsoCertification/.test(x.type));
  ok(!!c, "發證者列出自己簽發、狀態為 active 的 ISO 證書");
  let st = await issuer.credentialStatus(c.id);
  ok(st.method === "status-list" && st.state === "active" && ["revocation", "suspension"].every((p) => st.entries.some((e) => e.purpose === p && !e.set)),
    "查狀態：狀態清單、active，撤銷與暫停兩個位元都沒設");
  ok((await holder.credentialStatus(c.id)).state === "active", "持有人也查得到");
  await expectErr(() => issuer.credentialStatus("urn:uuid:00000000-0000-4000-8000-0000000000ff"), 404, "not_found", "不存在的憑證 → 404");
  let r = await raw("POST", "/api/v1/credentials/transition", { body: { credential_id: c.id, action: "suspend" } });
  ok(r.status === 400 && r.body?.error === "idempotency_key_required", "沒有 Idempotency-Key → 400");
  r = await raw("POST", "/api/v1/credentials/transition", { body: { credential_id: c.id, action: "suspend" }, key: "short" });
  ok(r.status === 400 && r.body?.error === "idempotency_key_required", "Idempotency-Key 太短 → 400");
  const k1 = newKey();
  let t = await issuer.transition({ credential_id: c.id, action: "suspend" }, k1);
  ok(t.previous_state === "active" && t.state === "suspended" && t.entries.find((e) => e.purpose === "suspension").set && t.anchor === null,
    "暫停 → suspended，暫停位元已設，沒有排入上鏈");
  const again = await issuer.transition({ credential_id: c.id, action: "suspend" }, k1);
  ok(issuer.last.replayed && JSON.stringify(again) === JSON.stringify(t), "同一把 key、同樣內容重送 → 原本的結果（Idempotent-Replayed），沒有再做一次");
  await expectErr(() => issuer.transition({ credential_id: c.id, action: "revoke" }, k1), 409, "idempotency_conflict", "同一把 key 換成別的內容 → 409");
  await expectErr(() => holder.transition({ credential_id: c.id, action: "reinstate" }, newKey()), 403, "forbidden", "持有人不能改狀態 → 403");
  await expectErr(() => issuer.transition({ credential_id: c.id, action: "suspend" }, newKey()), 409, "invalid_transition", "已暫停再暫停 → 409");
  t = await issuer.transition({ credential_id: c.id, action: "reinstate" }, newKey());
  ok(t.previous_state === "suspended" && t.state === "active", "恢復 → active");
  await expectErr(() => issuer.transition({ credential_id: c.id, action: "delete" }, newKey()), 400, "invalid_request", "不認得的 action → 400");
  const chainCred = list.find((x) => x.issued && x.status === "chain");
  if (chainCred) await expectErr(() => issuer.transition({ credential_id: chainCred.id, action: "revoke" }, newKey()), 409, "chain_status", "狀態記在鏈上的憑證不走狀態清單 → 409");

  section(`${label}：上鏈`);
  const acct = await issuer.chainAccount();
  ok(/^0x[0-9a-fA-F]{40}$/.test(acct.address) && acct.chain_id === 11155111 && acct.usable === true, `平台的上鏈帳戶 ${acct.address.slice(0, 10)}…：Sepolia、有餘額、可用`);
  const ka = newKey();
  let job = await issuer.requestAnchor("status-lists", ka);
  ok(issuer.last.status === 202 && job.id && ["queued", "submitted", "confirmed"].includes(job.state), `建立上鏈工作 → 202（${job.state}）`);
  const replay = await issuer.requestAnchor("status-lists", ka);
  ok(issuer.last.replayed && replay.id === job.id, "網路斷掉後用同一把 key 重送 → 同一個工作，不會送兩筆交易");
  const states = [];
  job = await issuer.waitForAnchor(job.id, { intervalMs: 40, timeoutMs: 15000, onUpdate: (j) => states.push(j.state) });
  ok(job.state === "confirmed" && /^0x[0-9a-f]{64}$/i.test(job.tx_hash) && job.lists?.length >= 2 && job.attestation_uids.length === job.lists.length,
    `工作完成（輪詢看到 ${states.join(" → ")}）：一筆交易錨定 ${job.lists?.length} 份清單`, JSON.stringify(job));
  st = await issuer.credentialStatus(c.id);
  ok(st.entries.every((e) => e.anchor.state === "current" && e.anchor.tx_hash === job.tx_hash), "憑證的兩份清單都標示為已錨定最新版本");
  await expectErr(() => issuer.requestAnchor("status-lists", newKey()), 409, "nothing_to_anchor", "沒有變動再要求錨定 → 409");
  await expectErr(() => issuer.requestAnchor("audit-head", newKey()), 403, "forbidden", "一般租戶不能錨定稽核鏈頭 → 403");
  await expectErr(() => issuer.requestAnchor("everything", newKey()), 400, "invalid_request", "不認得的 kind → 400");
  await expectErr(() => holder.anchor(job.id), 404, "not_found", "別的租戶查不到這個工作 → 404");
  ok((await issuer.anchors()).jobs.some((j) => j.id === job.id), "工作列表裡有這一筆");

  t = await issuer.transition({ credential_id: c.id, action: "revoke", anchor: true }, newKey());
  const rev = t.entries.find((e) => e.purpose === "revocation");
  ok(t.state === "revoked" && rev.set && rev.anchor.state === "behind" && t.anchor?.id, "撤銷並排入上鏈：撤銷位元已設，清單有新版本、錨定落後一版");
  job = await wait(issuer, t.anchor.id);
  ok(job.state === "confirmed" && job.lists.length === 1 && job.lists[0].purpose === "revocation", "只有變動的撤銷清單被錨定");
  ok((await issuer.credentialStatus(c.id)).entries.find((e) => e.purpose === "revocation").anchor.state === "current", "撤銷清單錨定到最新版本");
  await expectErr(() => issuer.transition({ credential_id: c.id, action: "reinstate" }, newKey()), 409, "already_revoked", "撤銷後不能恢復 → 409");
  await expectErr(() => issuer.transition({ credential_id: c.id, action: "revoke" }, newKey()), 409, "already_revoked", "撤銷後再撤銷 → 409");

  const ao = await operator.requestAnchor("audit-head", newKey());
  const done = await wait(operator, ao.id);
  ok(done.state === "confirmed" && done.audit_seq > 0 && done.attestation_uids.length === 1, `平台營運錨定稽核鏈頭（第 ${done.audit_seq} 筆）→ confirmed`);
  await expectErr(() => C("not-a-real-token").credentials(), 401, "unauthorized", "錯的 token → 401");
  return { credentialId: c.id, k1 };
}

/* ---------- 1. the mock ---------- */
const mock = createMockServer();
const mockPort = await listen(mock);
await runContract("模擬伺服器", { base: `http://127.0.0.1:${mockPort}`, tokens: { issuer: "mock-tenant-a", holder: "mock-tenant-b", operator: "mock-operator" } });
const health = await fetch(`http://127.0.0.1:${mockPort}/mock/health`);
ok(health.headers.get("x-dpp-mock") === "true" && (await health.json()).chain === false, "模擬伺服器自己標明是模擬（X-DPP-Mock、沒有鏈）");
mock.close();

/* ---------- 2. the real backend, chain = in-memory EAS ---------- */
const { createFakeEas } = await import("./fake-eas.js");
const fake = createFakeEas(ethers);
// balance: a bigint, or a function returning one per call (to empty the account between the request and the send)
const fakeSender = (balance = 10n ** 18n) => (wallet) => {
  const results = new Map();
  return {
    address: wallet.address,
    balance: async () => (typeof balance === "function" ? balance() : balance),
    async send(method, args) { const res = await fake.send({ address: wallet.address }, method, args); results.set(res.hash, res); return { hash: res.hash }; },
    async receipt(hash) { const res = results.get(hash); return { hash, block: res.block, uids: res.uids ?? [res.uid] }; },
  };
};
async function startPlatform(dataDir, chain) {
  const server = http.createServer();
  const port = await listen(server);
  const app = await createPlatformApi({ publicUrl: `http://localhost:${port}`, dataDir, backupEveryMs: 0, chain: { senderFor: fakeSender(), retryDelayMs: 10, ...chain } });
  app.P.EAS.reader = () => fake.reader;
  app.P.ChainStatus.blockNumber = async () => 0; // EAS credentials: search the fake chain from its start
  server.on("request", app.handler);
  return { server, app, base: `http://127.0.0.1:${port}` };
}
const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "dpp-status-chain-"));
let s = await startPlatform(dataDir);
const keys = s.app.freshKeys;
const { credentialId, k1 } = await runContract("平台後端", { base: s.base, tokens: { issuer: keys.tqv, holder: keys.fantech, operator: keys.platform } });

section("平台後端：鏈上紀錄真的被驗證採用");
{
  const P = s.app.P;
  const root = Object.values(P.Store.state.orgs).find((o) => o.kind === "root");
  const doc = await (await fetch(`${s.base}/api/v1/hosted?url=${encodeURIComponent(P.DidService.url(root))}`)).json();
  const svc = doc.service?.find((x) => x.type === "DppAnchorAccount");
  ok(svc && String(svc.serviceEndpoint).toLowerCase().endsWith(s.app.relayer.address.toLowerCase()), "平台 did.json 公布伺服器的上鏈帳戶（DppAnchorAccount）");
  const vc = P.Store.state.credentials[credentialId].vc;
  const v = await (await fetch(`${s.base}/api/v1/verify`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ credential: vc }) })).json();
  const status = v.checks?.find((x) => x.key === "status");
  ok(v.verdict === "invalid" && status?.status === "fail" && /已被發證者撤銷/.test(status.detail) && /鏈上最新錨定一致/.test(status.detail),
    `驗證撤銷的憑證：✗「${status?.detail}」`, JSON.stringify(status));
  const atts = [...fake.atts.values()].filter((a) => a.attester.toLowerCase() === s.app.relayer.address.toLowerCase());
  ok(atts.length >= 4 && fake.schemas.size === 2, `鏈上：伺服器帳戶寫了 ${atts.length} 筆 attestation，第一次使用時自動註冊了 2 個 schema`);
  ok(P.Store.state.anchors.length === 1 && Object.keys(P.Store.state.listAnchors).length >= 2, "平台帳本記下稽核錨定與清單錨定（和 MetaMask 路徑用同一套核對）");
  ok(P.Store.state.audit.some((e) => e.action === "撤銷") && P.Store.state.audit.some((e) => e.action === "狀態清單錨定"), "稽核紀錄有撤銷與清單錨定");
}

section("平台後端：重新啟動");
s.server.close();
s = await startPlatform(dataDir);
{
  const issuer = new DppStatusChainClient(s.base, keys.tqv);
  ok((await issuer.anchors()).jobs.filter((j) => j.state === "confirmed").length === 2, "上鏈工作紀錄保留下來");
  const again = await issuer.transition({ credential_id: credentialId, action: "suspend" }, k1);
  ok(issuer.last.replayed && again.state === "suspended", "重啟後同一把 Idempotency-Key 仍然回傳原本的結果，不會重做");
  ok(s.app.relayer.address === (await issuer.chainAccount()).address, "上鏈帳戶不變（金鑰在資料目錄）");
  const keyFile = fs.readFileSync(path.join(dataDir, "chain-key.json"), "utf8");
  const served = await fetch(`${s.base}/chain-key.json`);
  ok(keyFile.includes("privateKey") && served.status === 404, "上鏈私鑰只在資料目錄裡，伺服器不會提供這個檔案");
  const cross = await fetch(`${s.base}/api/v1/credentials/transition`, { method: "POST", headers: { Origin: "https://chenyan1114.github.io", Authorization: `Bearer ${keys.tqv}`, "Content-Type": "application/json" }, body: "{}" });
  ok(cross.status === 400 && cross.headers.get("access-control-allow-origin") === "*", "錯誤回應也帶 CORS 標頭：別的網域的網頁（例如 demo.html）讀得到 400／403／409 的內容");
}

section("平台後端：拒絕與失敗");
{
  const P = s.app.P;
  const issuer = new DppStatusChainClient(s.base, keys.tqv);
  const rec = Object.values(P.Store.state.credentials).find((x) => x.issuerOrg === "tqv" && x.vc.id !== credentialId && P.Issuance.statusOf(x.vc) === "active");
  await issuer.transition({ credential_id: rec.vc.id, action: "suspend" }, newKey());
  const fixed = P.Store.state.anchorAccount;
  P.Store.state.anchorAccount = ethers.Wallet.createRandom().address;
  await expectErr(() => issuer.requestAnchor("status-lists", newKey()), 409, "anchor_account_mismatch", "平台錨定帳戶已固定為別的帳戶（例如之前用 MetaMask）→ 409");
  const acct = await issuer.chainAccount();
  ok(acct.usable === false && /已經固定/.test(acct.problem), "帳戶資訊標示不可用並說明原因");
  P.Store.state.anchorAccount = fixed;
  s.server.close();

  const poorDir = fs.mkdtempSync(path.join(os.tmpdir(), "dpp-status-chain-poor-"));
  const poor = await startPlatform(poorDir, { senderFor: fakeSender(0n) });
  let tqv = new DppStatusChainClient(poor.base, poor.app.freshKeys.tqv);
  const acc = await tqv.chainAccount();
  ok(acc.usable === false && acc.balance_wei === "0", "沒有 ETH 的帳戶：標示不可用");
  await expectErr(() => tqv.requestAnchor("status-lists", newKey()), 409, "account_unfunded", "沒有 ETH 時不建立工作 → 409（不佔每日額度）");
  poor.server.close();
  fs.rmSync(poorDir, { recursive: true, force: true });

  // The account empties between the request and the send; the daily budget is 1 job
  const lateDir = fs.mkdtempSync(path.join(os.tmpdir(), "dpp-status-chain-late-"));
  let calls = 0;
  const late = await startPlatform(lateDir, { senderFor: fakeSender(() => (calls++ === 0 ? 10n ** 18n : 0n)), dailyLimit: 1 });
  tqv = new DppStatusChainClient(late.base, late.app.freshKeys.tqv);
  const job = await tqv.waitForAnchor((await tqv.requestAnchor("status-lists", newKey())).id, { intervalMs: 40, timeoutMs: 10000 });
  ok(job.state === "failed" && /沒有 Sepolia ETH/.test(job.error) && !job.tx_hash, "送出前帳戶沒錢了：工作失敗並說明原因，沒有送出交易");
  calls = 0;
  const quota = await tqv.requestAnchor("status-lists", newKey()).then(() => null, (e) => e);
  ok(quota?.status === 429 && quota.code === "quota_exceeded" && quota.retryAfter > 0, `超過每天的上鏈工作上限 → 429，Retry-After ${quota?.retryAfter} 秒`);
  late.server.close();
  fs.rmSync(lateDir, { recursive: true, force: true });

  // A public RPC that rate-limits or times out: the job keeps its state and retries; a revert fails at once
  const rateLimited = () => Object.assign(new Error("exceeded maximum retry limit"), { code: "SERVER_ERROR" });
  const flakySender = ({ sendFails = 0, receiptFails = 0, error = rateLimited }) => (wallet) => {
    const base = fakeSender()(wallet);
    const n = { send: 0, receipt: 0, sent: 0 };
    return {
      ...base, n,
      async send(method, args) { if (n.send++ < sendFails) throw error(); n.sent++; return base.send(method, args); },
      async receipt(hash) { if (n.receipt++ < receiptFails) throw Object.assign(new Error("timeout"), { code: "TIMEOUT" }); return base.receipt(hash); },
    };
  };
  const cases = [
    ["限流兩次、等收據逾時一次", { sendFails: 2, receiptFails: 1 }, (j, n) => j.state === "confirmed" && j.attempts === 3 && j.tx_hash && n.sent >= 1 && !j.error,
      (j) => `RPC 暫時出錯：工作保留狀態、自動重試 ${j.attempts} 次後完成，沒有判為失敗`],
    ["一直限流", { sendFails: 99 }, (j, n) => j.state === "failed" && j.attempts === 6 && /重試 6 次仍失敗/.test(j.error) && n.sent === 0,
      (j) => `RPC 一直限流：重試 ${j.attempts} 次後才判失敗，錯誤說明有寫`],
    ["合約 revert", { sendFails: 99, error: () => Object.assign(new Error("execution reverted"), { code: "CALL_EXCEPTION" }) }, (j) => j.state === "failed" && j.attempts === 0 && /reverted/.test(j.error),
      () => "交易被合約拒絕（revert）不是暫時性錯誤：不重試，直接失敗"],
  ];
  for (const [label, opts, check, msg] of cases) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "dpp-status-chain-flaky-"));
    let sender;
    const flaky = await startPlatform(dir, { senderFor: (w) => (sender = flakySender(opts)(w)) });
    const c = new DppStatusChainClient(flaky.base, flaky.app.freshKeys.tqv);
    const job = await c.waitForAnchor((await c.requestAnchor("status-lists", newKey())).id, { intervalMs: 40, timeoutMs: 20000 });
    ok(check(job, sender.n), `${label}：${msg(job)}`, JSON.stringify({ state: job.state, attempts: job.attempts, error: job.error, note: job.note }));
    flaky.server.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

section("平台後端：簽發也上鏈（EAS，平台帳戶逐張代送）");
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "dpp-status-chain-issue-"));
  const pf = await startPlatform(dir);
  const P = pf.app.P, relayer = pf.app.relayer.address;
  const tqv = new DppStatusChainClient(pf.base, pf.app.freshKeys.tqv), fan = new DppStatusChainClient(pf.base, pf.app.freshKeys.fantech);
  const issue = (body) => fetch(`${pf.base}/api/v1/credentials/iso`, { method: "POST", headers: { Authorization: `Bearer ${pf.app.freshKeys.tqv}`, "Content-Type": "application/json" },
    body: JSON.stringify({ holder: "fantech", standard: "ISO 9001:2015", number: "CHAIN-" + Math.random().toString(36).slice(2, 8), scope: "測試", validUntil: "2028-12-31", ...body }) })
    .then(async (r) => ({ status: r.status, body: await r.json() }));
  const wait = (id) => tqv.waitForAnchor(id, { intervalMs: 40, timeoutMs: 15000 });
  const verify = async (vc) => (await (await fetch(`${pf.base}/api/v1/verify`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ credential: vc }) })).json()).checks?.find((x) => x.key === "status");

  ok((await issue({ ledger: "list", anchor: true })).status === 400 && (await issue({ ledger: "erc1056", anchor: true })).status === 400, "anchor: true 只接受 ledger: \"eas\"（狀態清單或 ERC-1056 → 400）");
  let r = await issue({ ledger: "eas", anchor: true });
  const vc = r.body.credential, entry = [].concat(vc?.credentialStatus ?? [])[0];
  ok(r.status === 201 && r.body.anchor?.state === "queued" && r.body.anchor.kind === "credential" && r.body.anchor.action === "issued",
    "簽發帶 ledger: eas、anchor: true → 201 { credential, anchor }，排入「簽發」上鏈工作");
  ok(entry?.type === "EasVcStatus2026" && entry.account === relayer, "憑證的 credentialStatus 指向 EAS，紀錄帳戶是平台帳戶");
  const doc = await (await fetch(`${pf.base}/api/v1/hosted?url=${encodeURIComponent(P.DidService.url(P.Store.state.orgs.tqv))}`)).json();
  ok(doc.service?.some((x) => x.type === "DppLedgerAccount" && String(x.serviceEndpoint).toLowerCase().endsWith(relayer.toLowerCase())),
    "發證者的 did.json 公布平台帳戶（DppLedgerAccount，平台帳戶自己簽了同意書）");
  let job = await wait(r.body.anchor.id);
  ok(job.state === "confirmed" && job.tx_hash && fake.schemas.has(P.easSchemaUid("vc")), "簽發紀錄上鏈：第一次使用時自動註冊 vc schema，attestation 已確認");
  let st = await tqv.credentialStatus(vc.id);
  ok(st.method === "chain" && st.state === "active" && st.chain?.recorded?.[0]?.action === "issued" && !st.chain.pending.length, "查狀態：method chain、active，鏈上已確認「簽發」");
  let check = await verify(vc);
  ok(check?.status === "pass", `驗證者讀鏈：${check?.detail}`, JSON.stringify(check));

  await expectErr(() => fan.transition({ credential_id: vc.id, action: "suspend" }, newKey()), 403, "forbidden", "持有人不能改鏈上狀態 → 403");
  const sus = await tqv.transition({ credential_id: vc.id, action: "suspend" }, newKey());
  ok(sus.previous_state === "active" && sus.state === "suspended" && sus.anchor?.action === "suspended" && sus.chain.pending.length === 1,
    "暫停 → 立刻回應 suspended，並排入「暫停」上鏈工作（不用再帶 anchor）");
  const rei = await tqv.transition({ credential_id: vc.id, action: "reinstate" }, newKey());
  const rev = await tqv.transition({ credential_id: vc.id, action: "revoke" }, newKey());
  ok(rei.previous_state === "suspended" && rev.previous_state === "active" && rev.state === "revoked", "還沒上鏈也能接著恢復、撤銷：以排隊中的事件推算目前狀態");
  await expectErr(() => tqv.transition({ credential_id: vc.id, action: "reinstate" }, newKey()), 409, "already_revoked", "撤銷排入後再恢復 → 409 already_revoked");
  const done = [await wait(sus.anchor.id), await wait(rei.anchor.id), await wait(rev.anchor.id)];
  ok(done.every((j) => j.state === "confirmed"), `三筆事件照順序上鏈：${done.map((j) => j.action).join(" → ")}`);
  st = await tqv.credentialStatus(vc.id);
  ok(st.state === "revoked" && st.chain.recorded.map((x) => x.action).join(",") === "issued,suspended,reinstated,revoked", "鏈上紀錄：issued → suspended → reinstated → revoked");
  check = await verify(vc);
  ok(check?.status === "fail" && /撤銷/.test(check.detail), `驗證者讀鏈：✗ ${check?.detail}`);
  ok(P.Store.state.audit.some((e) => e.action === "鏈上撤銷" && /平台帳戶代送/.test(e.target)), "稽核紀錄記下「鏈上撤銷（平台帳戶代送）」");

  r = await issue({ ledger: "eas" }); // EAS without anchor: the platform account is bound now, so it records; nothing queued yet
  const late = r.body;
  await expectErr(() => tqv.transition({ credential_id: late.id, action: "suspend" }, newKey()), 409, "not_on_chain", "簽發紀錄還沒上鏈就想暫停 → 409 not_on_chain");
  job = await wait((await tqv.send("POST", "/api/v1/chain/anchors", { body: { kind: "credential", credential_id: late.id, action: "issued" }, idempotencyKey: newKey() })).id);
  ok(job.state === "confirmed" && (await tqv.credentialStatus(late.id)).state === "active", "用 POST /api/v1/chain/anchors {kind: credential} 補送簽發紀錄 → active");
  pf.server.close();
  fs.rmSync(dir, { recursive: true, force: true });
}

section("交接包");
{
  const contract = JSON.parse(fs.readFileSync(path.join(HANDOFF, "openapi.json"), "utf8"));
  ok(contract.openapi === "3.1.0" && Object.keys(contract.paths).length === 7, "合約：OpenAPI 3.1，7 個路徑");
  const sums = JSON.parse(fs.readFileSync(path.join(HANDOFF, "SHA256SUMS.json"), "utf8"));
  const stale = Object.entries(sums).filter(([f, h]) => createHash("sha256").update(fs.readFileSync(path.join(HANDOFF, f))).digest("hex") !== h).map(([f]) => f);
  const files = fs.readdirSync(HANDOFF).filter((f) => f !== "SHA256SUMS.json");
  ok(!stale.length && files.every((f) => sums[f]), "SHA256SUMS.json 與每個檔案相符（改了檔案要執行 npm run handoff:sums）", stale.join(", ") || files.filter((f) => !sums[f]).join(", "));
}
section("合約與後端的 API 描述一致");
{
  const contract = JSON.parse(fs.readFileSync(path.join(HANDOFF, "openapi.json"), "utf8"));
  s = await startPlatform(dataDir);
  const described = await (await fetch(`${s.base}/api/v1/openapi.json`)).json();
  const missing = Object.keys(contract.paths).filter((p) => !described.paths[p]);
  ok(!missing.length, "合約的每個路徑都出現在後端的 /api/v1/openapi.json", missing.join(", "));
  s.server.close();
}

fs.rmSync(dataDir, { recursive: true, force: true });
console.log(`\n${passed} 通過，${failed} 失敗`);
process.exit(failed ? 1 : 0);
