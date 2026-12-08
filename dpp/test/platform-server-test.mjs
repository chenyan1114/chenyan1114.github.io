/* End-to-end test of the DPP platform backend (server/platform/) over real HTTP, on a temporary data directory.
   Run: npm run test:platform-server   (offline: did.json and status lists are served by the platform's hosting) */
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createPlatformApi } from "../server/platform/api.mjs";

let passed = 0, failed = 0;
const ok = (cond, msg, detail = "") => { if (cond) { passed++; console.log("  ✓", msg); } else { failed++; console.log("  ✗", msg, detail); } };
const section = (t) => console.log(`\n[${t}]`);

const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "dpp-platform-"));
async function start(opts = {}) {
  const server = http.createServer();
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const publicUrl = `http://localhost:${server.address().port}`;
  const app = await createPlatformApi({ publicUrl, dataDir, backupEveryMs: 0, ...opts });
  server.on("request", app.handler);
  const call = async (method, p, { key, body, headers = {} } = {}) => {
    const res = await fetch(publicUrl + p, { method, headers: { ...(body && { "Content-Type": "application/json" }), ...(key && { Authorization: `Bearer ${key}` }), ...headers },
      body: body && JSON.stringify(body) });
    const type = res.headers.get("content-type") ?? "";
    return { status: res.status, type, headers: res.headers, body: type.includes("json") ? await res.json() : await res.text() };
  };
  return { server, app, publicUrl, call };
}

let s = await start({ demoSwitch: true });
const keys = s.app.freshKeys;
const PSU = "04712345000015";
let importedSerial = "SN-0100";
try {
  section("啟動與 API 描述");
  let r = await s.call("GET", "/api/v1/health");
  ok(r.status === 200 && r.body.tenants === 5 && r.body.passports >= 3, `服務正常：5 個租戶、${r.body.passports} 本護照`);
  r = await s.call("GET", "/api/v1/openapi.json");
  ok(r.body.openapi === "3.1.0" && Object.keys(r.body.paths).length >= 20, `OpenAPI 描述 ${Object.keys(r.body.paths ?? {}).length} 個路徑`);
  ok(["fantech", "tqv", "repair", "platform", "taf"].every((id) => keys[id]?.startsWith(`dpp_${id}_`)), "第一次啟動為每個租戶產生 API 金鑰");
  const plain = JSON.parse(fs.readFileSync(path.join(dataDir, "api-keys.local.json"), "utf8"));
  const stored = fs.readFileSync(path.join(dataDir, "keys.json"), "utf8");
  ok(plain.fantech === keys.fantech && !stored.includes(keys.fantech), "金鑰明文只寫一次給營運者；伺服器只存 SHA-256");

  section("GS1 Digital Link resolver（公開）");
  r = await s.call("GET", `/01/${PSU}/21/SN-0001`, { headers: { Accept: "text/html" } });
  ok(r.status === 200 && r.type.startsWith("text/html") && r.body.includes("智慧電源供應器 PSU-650") && r.body.includes("產品碳足跡"), "Accept: text/html → 人看的護照頁");
  ok(!r.body.includes("T10") && !r.body.includes("EU DoC"), "公開頁沒有受限與機關欄位");
  r = await s.call("GET", `/01/${PSU}/21/SN-0001`, { headers: { Accept: "application/json" } });
  ok(r.status === 200 && r.body.passport?.type?.includes("DigitalProductPassportCredential") && r.body.restricted === null, "Accept: application/json → 公開護照 VC，沒有受限 SD-JWT");
  r = await s.call("GET", `/01/${PSU}/21/SN-0001`, { headers: { "User-Agent": "Mozilla/5.0 Chrome/140", Accept: "*/*" } });
  ok(r.type.startsWith("text/html"), "沒指定 Accept 的瀏覽器 → HTML");
  r = await s.call("GET", `/01/4712345000015/21/SN-0001`, { headers: { Accept: "application/json" } });
  ok(r.status === 200, "13 碼 GTIN 也能查");
  ok((await s.call("GET", `/01/${PSU}/21/SN-0002`)).status === 404, "草稿（未發布）→ 404");
  ok((await s.call("GET", `/01/04712345000016/21/SN-0001`)).body.error === "invalid_gtin", "檢查碼錯誤 → invalid_gtin");
  const pub = await s.call("GET", `/api/v1/passports/${PSU}/SN-0001`);
  r = await s.call("POST", "/api/v1/verify", { body: { credential: pub.body.passport } });
  ok(r.body.verdict === "valid", "公開護照送去 /verify → 可信（簽章、信任鏈、狀態、有效期）", JSON.stringify(r.body.checks?.map((c) => c.status)));
  const did = await s.call("GET", `/api/v1/hosted?url=${encodeURIComponent("https://fantech.example/.well-known/did.json")}`);
  ok(did.body.id === "did:web:fantech.example", "代管的 did.json 查得到");

  section("租戶 API：金鑰、權限、流量");
  ok((await s.call("GET", "/api/v1/products")).status === 401, "沒有金鑰 → 401");
  ok((await s.call("GET", "/api/v1/products", { key: "dpp_fantech_wrong" })).status === 401, "錯的金鑰 → 401");
  r = await s.call("GET", "/api/v1/me", { key: keys.fantech });
  ok(r.body.id === "fantech" && r.body.kind === "brand", "金鑰對應到租戶（範例科技）");
  r = await s.call("GET", "/api/v1/products", { key: keys.fantech });
  ok(r.body.length === 3 && r.body.every((p) => p.link.startsWith(s.publicUrl + "/01/")), "列出自己的 3 個單品，連結指向本服務的 resolver");
  ok((await s.call("POST", "/api/v1/models", { key: keys.tqv, body: { gtin: "4712345000039", name: "x", category: "紡織品" } })).status === 403, "驗證機構不能建立產品 → 403");

  section("ERP 匯入 → 發布 → 公開查詢");
  const sap = JSON.parse(s.app.P.DppEngine.samples.sap);
  sap.SERNR = importedSerial;
  r = await s.call("POST", "/api/v1/imports", { key: keys.fantech, body: { adapter: "sap", input: JSON.stringify(sap), publish: true } });
  ok(r.status === 201 && r.body.published && r.body.missing.length === 0 && r.body.unmapped.includes("MATNR"), "SAP 匯出 → 既有型號下新增單品、草稿、直接發布", JSON.stringify(r.body));
  ok((await s.call("POST", "/api/v1/imports", { key: keys.fantech, body: { adapter: "sap", input: JSON.stringify(sap) } })).status === 409, "同一序號再匯入 → 409");
  r = await s.call("GET", `/01/${PSU}/21/${importedSerial}`, { headers: { Accept: "text/html" } });
  ok(r.status === 200 && r.body.includes("41.6"), "新護照馬上可以公開查詢");
  const textile = { gtin: "4712345000039", serial: "TX-0001", name: "有機棉 T 恤", category: "紡織品", fibre: "有機棉 95%", carbon: 6.2 };
  r = await s.call("POST", "/api/v1/imports", { key: keys.fantech, body: { adapter: "json", input: textile } });
  const txId = r.body.passportId;
  ok(r.status === 201 && !r.body.published && r.body.missing.length === 2, `新類別（紡織品）建立型號與草稿，列出 ${r.body.missing?.length} 個缺漏欄位`);
  const draft = (await s.call("GET", `/api/v1/passports/${txId}`, { key: keys.fantech })).body;
  const attrs = draft.draft.attributes.map((a) => (a.key === "svhc" ? { ...a, value: "無" } : a.key === "origin" ? { ...a, value: "台灣" } : a));
  ok((await s.call("PUT", `/api/v1/passports/${txId}/draft`, { key: keys.fantech, body: { attributes: attrs } })).status === 200, "補齊草稿欄位");
  ok((await s.call("GET", `/api/v1/passports/${txId}`, { key: keys.repair })).status === 403, "別的租戶讀不到這本護照草稿 → 403");
  r = await s.call("POST", `/api/v1/passports/${txId}/publish`, { key: keys.fantech });
  ok(r.status === 201 && r.body.version === 1 && r.body.link.endsWith("/01/04712345000039/21/TX-0001"), "發布 v1");
  r = await s.call("POST", `/api/v1/passports/${txId}/publish`, { key: keys.fantech });
  ok(r.body.version === 2, "再發布 → v2（舊版本保留）");

  section("授權存取：維修商出示 VP 取得受限欄位");
  const reqA = (await s.call("POST", "/api/v1/access-requests")).body;
  ok(!!reqA.challenge && !!reqA.domain, "取得一次性 challenge");
  const vp = (await s.call("POST", "/api/v1/wallet/presentations", { key: keys.repair, body: reqA })).body;
  ok(vp.holder === "did:web:repair.example" && vp.proof?.challenge === reqA.challenge, "維修商用平台代管的金鑰簽 VP，綁定 challenge");
  r = await s.call("POST", `/api/v1/passports/${PSU}/SN-0001/access`, { body: { presentation: vp } });
  ok(r.status === 200 && r.body.role === "partner" && typeof r.body.restricted === "string" &&
    r.body.disclosed?.restricted?.some((a) => a.key === "disassembly") && !r.body.disclosed.authority, "驗證通過 → 合作夥伴，拿到只揭露受限層級的 SD-JWT（有拆解步驟、沒有機關欄位）");
  r = await s.call("POST", `/api/v1/passports/${PSU}/SN-0001/access`, { body: { presentation: vp } });
  ok(r.status === 403 && r.body.errors?.includes("ChallengeReusedError"), "同一份 VP 再送 → 403 ChallengeReusedError");
  const reqB = (await s.call("POST", "/api/v1/access-requests")).body;
  ok((await s.call("POST", "/api/v1/wallet/presentations", { key: keys.tqv, body: reqB })).status === 201, "驗證機構也能簽 VP（它持有認可憑證）");

  section("選擇性揭露：維修商只出示授權範圍（SD-JWT VC）");
  const repairCredId = (await s.call("GET", "/api/v1/credentials", { key: keys.repair })).body.find((c) => c.kind === "repairer").id;
  const reqC = (await s.call("POST", "/api/v1/access-requests")).body;
  r = await s.call("POST", "/api/v1/wallet/presentations", { key: keys.repair, body: { ...reqC, format: "dc+sd-jwt", credential: repairCredId, disclose: ["scope"] } });
  const sdPres = r.body;
  ok(r.status === 201 && typeof sdPres === "string" && sdPres.split("~").length === 3, "錢包出示 SD-JWT：JWT＋一個揭露＋KB-JWT");
  r = await s.call("POST", `/api/v1/passports/${PSU}/SN-0001/access`, { body: { presentation: sdPres } });
  ok(r.status === 200 && r.body.role === "partner" && Object.keys(r.body.presented ?? {}).join() === "scope", "只揭露範圍 → 仍是合作夥伴；平台只看到 scope", JSON.stringify(r.body.steps ?? r.body));
  const restrictedSd = r.body.restricted;
  r = await s.call("POST", "/api/v1/verify", { body: { credential: restrictedSd } });
  ok(r.body.verdict === "valid" && r.body.format === "dc+sd-jwt" && r.body.hidden >= 1, "拿到的受限 SD-JWT 送 /verify → 可信，機關欄位沒有揭露");
  r = await s.call("POST", `/api/v1/passports/${PSU}/SN-0001/access`, { body: { presentation: sdPres } });
  ok(r.status === 403 && r.body.errors?.includes("ChallengeReusedError"), "同一份 SD-JWT 出示再送 → 403 ChallengeReusedError");
  ok((await s.call("POST", "/api/v1/wallet/presentations", { key: keys.fantech, body: { ...reqC, format: "dc+sd-jwt", credential: repairCredId, disclose: [] } })).status === 400,
    "別人的憑證不能拿來出示 → 400");
  const repairView = (await s.call("GET", "/api/v1/console/state", { key: keys.repair })).body.state.credentials;
  const brandView = (await s.call("GET", "/api/v1/console/state", { key: keys.fantech })).body.state.credentials;
  ok(typeof repairView[repairCredId]?.sdJwt === "string" && Object.values(brandView).filter((c) => c.kind === "iso").every((c) => typeof c.sdJwt === "string") &&
    Object.values(repairView).filter((c) => c.kind === "iso").every((c) => c.sdJwt === undefined), "主控台資料：持有人看得到自己的 SD-JWT，別人引用的證書不帶 SD-JWT");

  section("憑證狀態：只有發證者能改");
  const iso = (await s.call("GET", "/api/v1/credentials", { key: keys.tqv })).body.find((c) => c.kind === "iso" && c.issued);
  const enc = encodeURIComponent(iso.id);
  ok((await s.call("POST", `/api/v1/credentials/${enc}/status`, { key: keys.fantech, body: { purpose: "suspension", on: true } })).status === 403, "持有人（品牌商）不能改 → 403");
  r = await s.call("POST", `/api/v1/credentials/${enc}/status`, { key: keys.tqv, body: { purpose: "suspension", on: true } });
  ok(r.body.status === "suspended", "驗證機構暫停證書");
  const cert = s.app.P.Store.state.credentials[iso.id].vc;
  ok((await s.call("POST", "/api/v1/verify", { body: { credential: cert } })).body.verdict === "invalid", "公開驗證看到「已暫停」→ 不可信");
  await s.call("POST", `/api/v1/credentials/${enc}/status`, { key: keys.tqv, body: { purpose: "suspension", on: false } });

  section("帳號、登入與角色");
  const users = JSON.parse(fs.readFileSync(path.join(dataDir, "demo-users.local.json"), "utf8"));
  const usersStored = fs.readFileSync(path.join(dataDir, "users.json"), "utf8");
  const adminEmail = "admin@fantech.example";
  ok(Object.keys(users).length === 5 && !!users[adminEmail] && !usersStored.includes(users[adminEmail]), "每個租戶一位管理員；伺服器只存 scrypt 雜湊");
  const login = async (email, password) => {
    const res = await fetch(s.publicUrl + "/api/v1/session", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email, password }) });
    return { status: res.status, cookie: res.headers.get("set-cookie") ?? "", body: await res.json() };
  };
  ok((await login(adminEmail, "wrong-password")).status === 401, "密碼錯誤 → 401");
  ok((await login("nobody@x.example", "whatever")).status === 401, "沒有這個帳號 → 同樣的 401");
  let lg = await login(adminEmail, users[adminEmail]);
  const sid = /dpp_sid=([^;]+)/.exec(lg.cookie)?.[1];
  ok(lg.status === 200 && lg.body.org.id === "fantech" && /HttpOnly/.test(lg.cookie) && /SameSite=Strict/.test(lg.cookie), "登入成功：session cookie 是 HttpOnly、SameSite=Strict");
  const asUser = (cookieSid) => async (method, p, body, type = "application/json") => {
    const res = await fetch(s.publicUrl + p, { method, headers: { Cookie: `dpp_sid=${cookieSid}`, ...(body !== undefined && { "Content-Type": type }) },
      body: body === undefined ? undefined : typeof body === "string" ? body : JSON.stringify(body) });
    return { status: res.status, body: await res.json().catch(() => null) };
  };
  const admin = asUser(sid);
  r = await admin("GET", "/api/v1/session");
  ok(r.body.role === "admin" && r.body.user.email === adminEmail, "GET /session：管理員");
  ok((await admin("POST", "/api/v1/models", "gtin=4712345000046&name=x&category=電池", "application/x-www-form-urlencoded")).status === 415, "用登入狀態送非 JSON 的修改 → 415（擋跨站表單）");

  r = await admin("GET", "/api/v1/console/state");
  const st = r.body.state;
  ok(r.body.session.org.id === "fantech" && Object.values(st.models).every((m) => m.orgId === "fantech" || Object.values(st.items).some((i) => i.gtin === m.gtin)), "主控台資料：自己的型號＋公開的護照");
  ok(Object.values(st.kms).every((k) => k.orgId === "fantech" && !("sealed" in k)) && Object.keys(st.kms).length >= 1, "只有自己的金鑰，而且沒有私鑰（sealed）");
  ok(!Object.values(st.credentials).some((c) => c.kind === "section" && c.issuerOrg !== "fantech") && st.audit.every((e) => e.actor === "fantech"), "看不到別人的受限欄位 VC 與稽核紀錄");
  const anon = (await s.call("GET", "/api/v1/console/state")).body;
  ok(anon.session === null && Object.keys(anon.state.kms).length === 0 && Object.values(anon.state.passports).every((p) => p.state === "published" && !p.draft.attributes.length),
    "未登入：只有已發布護照等公開資料，沒有草稿與金鑰");

  r = await admin("POST", "/api/v1/members", { email: "viewer@fantech.example", name: "檢視者", role: "viewer" });
  ok(r.status === 201 && r.body.password?.length >= 12, "管理員新增檢視者，拿到一次性初始密碼");
  const viewerPw = r.body.password;
  ok((await admin("POST", "/api/v1/members", { email: "viewer@fantech.example", name: "x", role: "viewer" })).status === 409, "重複 email → 409");
  const vsid = /dpp_sid=([^;]+)/.exec((await login("viewer@fantech.example", viewerPw)).cookie)?.[1];
  const viewer = asUser(vsid);
  ok((await viewer("GET", "/api/v1/products")).status === 200, "檢視者可以讀");
  r = await viewer("POST", "/api/v1/models", { gtin: "4712345000046", name: "x", category: "電池" });
  ok(r.status === 403 && r.body.error_description.includes("editor"), "檢視者不能寫 → 403");
  ok((await viewer("GET", "/api/v1/members")).status === 403, "檢視者不能管理成員 → 403");

  r = await admin("POST", "/api/v1/api-keys", { label: "SAP 正式環境" });
  const newKey = r.body.key;
  ok(r.status === 201 && newKey.startsWith("dpp_fantech_") && r.body.apiKey.prefix.endsWith("…"), "建立 API 金鑰：明文只回這一次，列表只顯示前綴");
  ok((await s.call("GET", "/api/v1/me", { key: newKey })).body.role === "editor", "API 金鑰的權限是編輯");
  await admin("DELETE", `/api/v1/api-keys/${r.body.apiKey.id}`);
  ok((await s.call("GET", "/api/v1/me", { key: newKey })).status === 401, "撤銷後立刻失效 → 401");
  ok((await s.call("GET", "/api/v1/members", { key: keys.fantech })).status === 403, "API 金鑰不能管理成員（需要管理員登入）");

  section("主控台需要的寫入 API");
  const tqvPw = users["admin@cert.tqv.example"];
  const tqv = asUser(/dpp_sid=([^;]+)/.exec((await login("admin@cert.tqv.example", tqvPw)).cookie)?.[1]);
  r = await tqv("POST", "/api/v1/credentials/iso", { holder: "fantech", standard: "ISO 45001:2018", number: "TW-OHS-2026-0001", scope: "職業安全衛生管理", validUntil: "2029-12-31" });
  ok(r.status === 201 && r.body.credentialSubject.certificationStandard === "ISO 45001:2018", "驗證機構簽發 ISO 證書");
  ok((await admin("POST", "/api/v1/credentials/iso", { holder: "fantech", standard: "x", number: "y", scope: "z", validUntil: "2030-01-01" })).status === 403, "品牌商不能簽 ISO 證書 → 403");
  r = await admin("POST", "/api/v1/credentials/repairer", { holder: "repair", scope: "PB 系列" });
  ok(r.status === 201 && r.body.type.includes("AuthorizedRepairerCredential"), "品牌商授權維修商");
  r = await admin("POST", "/api/v1/keys/rotate", {});
  const docAfter = (await s.call("GET", `/api/v1/hosted?url=${encodeURIComponent("https://fantech.example/.well-known/did.json")}`)).body;
  ok(r.status === 201 && docAfter.verificationMethod.length === 2, "管理員輪替簽章金鑰：did.json 變成兩把（舊的退役但保留）");
  ok((await viewer("POST", "/api/v1/keys/rotate", {})).status === 403, "檢視者不能輪替金鑰 → 403");
  ok((await s.call("POST", "/api/v1/verify", { body: { credential: pub.body.passport } })).body.verdict === "valid", "輪替後舊護照照樣可信");

  await admin("DELETE", "/api/v1/session");
  ok((await admin("GET", "/api/v1/session")).status === 401, "登出後 session 失效");
  const html = await fetch(s.publicUrl + "/platform/index.html");
  const txt = await html.text();
  ok(html.status === 200 && txt.includes("./js/remote.js") && (await fetch(s.publicUrl + "/js/vc-engine.js")).status === 200, "伺服器同時提供主控台（/platform/）與它載入的引擎");
  ok((await fetch(s.publicUrl + "/server/platform/auth.mjs")).status === 404 && (await fetch(s.publicUrl + "/data/platform/state.json")).status === 404, "其他檔案（伺服器程式、資料）不會被提供");

  section("本機示範：免密碼切換帳號（只在本機直接連線時）");
  {
    // Raw HTTP, so the test controls the Host header and proxy headers like a tunnel would send them
    const raw = (method, p, { headers = {}, body } = {}) => new Promise((resolve, reject) => {
      const port = new URL(s.publicUrl).port;
      const req = http.request({ host: "127.0.0.1", port, path: p, method,
        headers: { ...(body !== undefined && { "Content-Type": "application/json" }), ...headers } }, (res) => {
        let d = "";
        res.on("data", (c) => (d += c));
        res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: d ? JSON.parse(d) : null }));
      });
      req.on("error", reject);
      if (body !== undefined) req.write(typeof body === "string" ? body : JSON.stringify(body));
      req.end();
    });
    const localHost = { Host: `localhost:${new URL(s.publicUrl).port}` };
    r = await raw("GET", "/api/v1/demo/accounts", { headers: localHost });
    ok(r.status === 200 && r.body.accounts.length === 5 && r.body.accounts.every((a) => a.email && a.orgName && !("password" in a) && !("hash" in a) && !("salt" in a)),
      "本機（Host: localhost）列出 5 個示範帳號，不含密碼與雜湊");
    ok((await raw("GET", "/api/v1/demo/accounts")).status === 200, "Host: 127.0.0.1 也可以");
    r = await raw("POST", "/api/v1/demo/switch", { headers: localHost, body: { email: "admin@cert.tqv.example" } });
    const swSid = /dpp_sid=([^;]+)/.exec(r.headers["set-cookie"]?.[0] ?? "")?.[1];
    ok(r.status === 200 && r.body.org.id === "tqv" && /HttpOnly/.test(r.headers["set-cookie"]?.[0] ?? ""), "本機切換成驗證機構管理員：照常建立 session");
    const sw = asUser(swSid);
    r = await sw("GET", "/api/v1/session");
    ok(r.body.role === "admin" && r.body.org.id === "tqv", "切換後角色與組織就是那個帳號的（管理員、驗證機構）");
    ok((await sw("POST", "/api/v1/models", { gtin: "4712345000053", name: "x", category: "電池" })).status === 403, "權限不變：驗證機構照樣不能建立產品");
    ok((await raw("POST", "/api/v1/demo/switch", { headers: localHost, body: { email: "viewer@fantech.example" } })).body?.error === "not_a_demo_account",
      "不在示範檔裡的帳號（後來新增的成員）→ 拒絕");
    ok((await raw("POST", "/api/v1/demo/switch", { headers: localHost, body: { email: "nobody@x.example" } })).body?.error === "not_a_demo_account", "不存在的帳號 → 拒絕");
    ok((await raw("POST", "/api/v1/demo/switch", { headers: { ...localHost, "Content-Type": "application/x-www-form-urlencoded" }, body: "email=admin%40cert.tqv.example" })).status === 415,
      "不是 JSON（跨站表單）→ 415");
    r = await raw("GET", "/api/v1/demo/api-keys", { headers: { ...localHost, "Sec-Fetch-Site": "same-origin" } });
    const demoKeys = r.body?.keys ?? {};
    ok(r.status === 200 && /^dpp_tqv_/.test(demoKeys.tqv ?? "") && /^dpp_fantech_/.test(demoKeys.fantech ?? "") && !r.headers["access-control-allow-origin"],
      "本機同源頁面讀得到示範租戶的 API 金鑰，回應沒有 CORS 標頭");
    ok((await raw("GET", "/api/v1/me", { headers: { Authorization: `Bearer ${demoKeys.fantech}` } })).body?.id === "fantech", "自動帶入的金鑰真的能用");
    for (const [label, headers] of [["別的網站（Origin）", { ...localHost, Origin: "https://evil.example" }], ["Sec-Fetch-Site: cross-site", { ...localHost, "Sec-Fetch-Site": "cross-site" }],
      ["Sec-Fetch-Site: same-site", { ...localHost, "Sec-Fetch-Site": "same-site" }], ["經過 tunnel", { ...localHost, "X-Forwarded-For": "203.0.113.7" }], ["Host 是 tunnel 網址", { Host: "abc-def.trycloudflare.com" }]]) {
      r = await raw("GET", "/api/v1/demo/api-keys", { headers });
      ok(r.status === 403 && !JSON.stringify(r.body).includes("dpp_"), `示範金鑰：${label} → 403，不含金鑰`);
    }
    const tunnelCases = [
      ["X-Forwarded-For", { ...localHost, "X-Forwarded-For": "203.0.113.7" }],
      ["CF-Connecting-IP", { ...localHost, "CF-Connecting-IP": "203.0.113.7" }],
      ["Host 是 tunnel 網址", { Host: "abc-def.trycloudflare.com" }],
      ["Forwarded", { ...localHost, Forwarded: "for=203.0.113.7" }],
    ];
    for (const [label, headers] of tunnelCases) {
      const list = await raw("GET", "/api/v1/demo/accounts", { headers });
      const swt = await raw("POST", "/api/v1/demo/switch", { headers, body: { email: "admin@fantech.example" } });
      ok(list.status === 403 && swt.status === 403 && !swt.headers["set-cookie"], `經過 tunnel（${label}）→ 清單與切換都 403，沒有發 session`);
    }
  }

  section("伺服器模式的鏈上錨定：瀏覽器錢包送交易，伺服器到鏈上核對");
  {
    const { createFakeEas } = await import("./fake-eas.js");
    const { ethers } = await import("ethers");
    const fake = createFakeEas(ethers);
    const P = s.app.P;
    const realReader = P.EAS.reader;
    P.EAS.reader = () => fake.reader; // the server reads "the chain" from the in-memory EAS
    const operator = { address: ethers.Wallet.createRandom().address }, stranger = { address: ethers.Wallet.createRandom().address };
    for (const name of ["anchor", "statusList"]) await fake.send(operator, "register", [P.EAS.schemas[name].def, ethers.ZeroAddress, P.EAS.schemas[name].revocable]);
    const attest = (who, name, values) => fake.send(who, "attest", [{ schema: P.easSchemaUid(name), data: { recipient: ethers.ZeroAddress, expirationTime: 0,
      revocable: false, refUID: ethers.ZeroHash, data: P.easEncode(name, values), value: 0 } }]);
    const rootPw = users["admin@trust.dpp-platform.example"];
    const root = asUser(/dpp_sid=([^;]+)/.exec((await login("admin@trust.dpp-platform.example", rootPw)).cookie)?.[1]);
    const head = (await root("GET", "/api/v1/audit")).body.entries.at(-1);

    let res = await attest(operator, "anchor", ["0x" + head.hash, head.seq]);
    ok((await s.call("POST", "/api/v1/anchors", { key: keys.platform, body: { uid: res.uid } })).status === 403, "API 金鑰（編輯）不能登記錨定 → 403");
    r = await root("POST", "/api/v1/anchors", { uid: res.uid, tx: res.hash, block: res.block });
    ok(r.status === 201 && r.body.seq === head.seq && r.body.head === head.hash, `伺服器到鏈上讀回 attestation，雜湊等於帳本第 ${head.seq} 筆 → 登記`);
    const rootDoc = (await s.call("GET", `/api/v1/hosted?url=${encodeURIComponent("https://trust.dpp-platform.example/.well-known/did.json")}`)).body;
    ok(rootDoc.service?.[0]?.serviceEndpoint === `eip155:11155111:${operator.address}`, "第一次錨定決定錨定帳戶，公布在平台的 did.json");
    ok((await root("POST", "/api/v1/anchors", { uid: res.uid })).body.error_description?.includes("已經登記過"), "同一筆不能登記兩次");
    const wrong = await attest(operator, "anchor", ["0x" + "ab".repeat(32), head.seq]);
    ok((await root("POST", "/api/v1/anchors", { uid: wrong.uid })).body.error_description?.includes("不同"), "雜湊和帳本對不上（瀏覽器端被竄改過）→ 拒絕");
    const other = await attest(stranger, "anchor", ["0x" + head.hash, head.seq]);
    ok((await root("POST", "/api/v1/anchors", { uid: other.uid })).body.error_description?.includes("錨定帳戶是"), "別的帳戶寫的錨定 → 拒絕");
    ok((await root("POST", "/api/v1/anchors", { uid: "0x" + "12".repeat(32) })).body.error_description?.includes("找不到"), "鏈上沒有這筆 → 拒絕");
    const audit = (await root("GET", "/api/v1/audit")).body;
    ok(audit.entries.at(-1).action === "錨定上鏈" && audit.chain.ok, "登記本身記進稽核帳本，雜湊鏈仍完整");
    ok((await root("GET", "/api/v1/console/state")).body.state.anchors.length === 1, "主控台資料帶著錨定紀錄（平台營運）");

    const lists = Object.values(P.Store.state.statusLists).filter((l) => l.vc);
    const values = await Promise.all(lists.map(async (l) => [l.url, await P.StatusLedger.digest(l.vc)]));
    const multi = await fake.send(operator, "multiAttest", [[{ schema: P.easSchemaUid("statusList"), data: values.map((v) => ({ recipient: ethers.ZeroAddress,
      expirationTime: 0, revocable: false, refUID: ethers.ZeroHash, data: P.easEncode("statusList", v), value: 0 })) }]]);
    r = await root("POST", "/api/v1/status-anchors", { uids: multi.uids, tx: multi.hash, block: multi.block });
    ok(r.status === 201 && r.body.accepted === lists.length, `一筆交易錨定 ${lists.length} 份狀態清單，伺服器逐筆核對後登記`);
    P.StatusLedger.cache = null;
    const passportNow = (await s.call("GET", `/api/v1/passports/${PSU}/SN-0001`)).body.passport;
    const vr = (await s.call("POST", "/api/v1/verify", { body: { credential: passportNow } })).body;
    ok(vr.checks.find((c) => c.key === "status").detail.includes("與鏈上最新錨定一致"), "公開驗證：狀態清單與鏈上最新錨定一致", JSON.stringify(vr.checks.find((c) => c.key === "status")));
    const forged = await attest(operator, "statusList", [lists[0].url, "0x" + "cd".repeat(32)]);
    ok((await root("POST", "/api/v1/status-anchors", { uids: [forged.uid] })).body.error_description?.includes("不是平台發布過"), "雜湊不是平台發布過的任何一版 → 拒絕");
    ok((await admin("POST", "/api/v1/status-anchors", { uids: multi.uids })).status === 401, "品牌商（已登出）不能登記");

    // VC history on chain, chosen when issuing: the CB binds its account, issues with ledger "eas", attests from "MetaMask"
    P.ChainStatus.blockNumber = async () => 12080000;
    for (const name of ["vc", "suspension"]) await fake.send(operator, "register", [P.EAS.schemas[name].def, ethers.ZeroAddress, P.EAS.schemas[name].revocable]);
    const cbWallet = ethers.Wallet.createRandom();
    r = await tqv("POST", "/api/v1/credentials/iso", { holder: "fantech", standard: "ISO 50001:2018", number: "CHAIN-1", scope: "能源管理", validUntil: "2030-01-01", ledger: "eas" });
    ok(r.status >= 400 && /綁定/.test(r.body.error_description), "還沒綁定帳戶就選上鏈 → 拒絕");
    const consent = P.ledgerBindMessage("did:web:cert.tqv.example", cbWallet.address);
    ok((await s.call("POST", "/api/v1/ledger-accounts", { key: keys.tqv, body: { address: cbWallet.address, signature: await cbWallet.signMessage(consent) } })).status === 403,
      "API 金鑰不能綁定帳戶（需要管理員）");
    r = await tqv("POST", "/api/v1/ledger-accounts", { address: cbWallet.address, signature: await ethers.Wallet.createRandom().signMessage(consent) });
    ok(r.status === 400 && r.body.error === "invalid_signature", "同意書不是這個帳戶簽的 → 400");
    r = await tqv("POST", "/api/v1/ledger-accounts", { address: cbWallet.address, signature: await cbWallet.signMessage(consent) });
    const tqvDoc = (await s.call("GET", `/api/v1/hosted?url=${encodeURIComponent("https://cert.tqv.example/.well-known/did.json")}`)).body;
    ok(r.status === 201 && tqvDoc.service?.some((x) => x.type === "DppLedgerAccount" && x.serviceEndpoint.includes(`eip155:11155111:${cbWallet.address}`)),
      "綁定帳戶 → 公布在驗證機構的 did.json");
    r = await tqv("POST", "/api/v1/credentials/iso", { holder: "fantech", standard: "ISO 50001:2018", number: "CHAIN-1", scope: "能源管理", validUntil: "2030-01-01", ledger: "eas" });
    const chainVc = r.body;
    ok(r.status === 201 && chainVc.credentialStatus?.type === "EasVcStatus2026" && chainVc.credentialStatus.account === cbWallet.address, "選 EAS 簽發 → credentialStatus 指向 EAS 與綁定帳戶");
    const cid = encodeURIComponent(chainVc.id);
    ok((await tqv("POST", `/api/v1/credentials/${cid}/chain`, { action: "issued", tx: "0x" + "11".repeat(32) })).status === 409, "鏈上還沒有紀錄就來登記 → 409");
    const issuedTx = await fake.send({ address: cbWallet.address }, "attest", [{ schema: P.easSchemaUid("vc"), data: { recipient: ethers.ZeroAddress, expirationTime: 0,
      revocable: true, refUID: ethers.ZeroHash, data: P.easEncode("vc", [P.vcStatusKey(chainVc), await P.vcDigest(chainVc)]), value: 0 } }]);
    r = await tqv("POST", `/api/v1/credentials/${cid}/chain`, { action: "issued", tx: issuedTx.hash });
    ok(r.status === 201 && r.body.action === "issued", "瀏覽器送出 attest 後登記 → 伺服器讀鏈核對，記入稽核");
    ok((await admin("POST", `/api/v1/credentials/${cid}/chain`, { action: "issued", tx: issuedTx.hash })).status === 401, "別的租戶（已登出）不能登記");
    r = await s.call("POST", "/api/v1/verify", { body: { credential: chainVc } });
    ok(r.body.verdict === "valid" && r.body.checks.find((c) => c.key === "status").detail.includes("EAS"), "公開驗證：讀鏈上 EAS 紀錄 → 有效", JSON.stringify(r.body.checks?.find((c) => c.key === "status")));
    await fake.send({ address: cbWallet.address }, "revoke", [{ schema: P.easSchemaUid("vc"), data: { uid: issuedTx.uid, value: 0 } }]);
    r = await s.call("POST", "/api/v1/verify", { body: { credential: chainVc } });
    ok(r.body.verdict === "invalid" && r.body.checks.find((c) => c.key === "status").detail.includes("撤銷"), "在鏈上撤銷 → 公開驗證 ✗");
    ok((await tqv("POST", `/api/v1/credentials/${cid}/status`, { purpose: "revocation", on: true })).status >= 400, "鏈上憑證不能用狀態清單 API 改");
    P.EAS.reader = realReader;
    P.StatusLedger.cache = null;
  }

  section("稽核、事件、備份與封存");
  r = await s.call("GET", "/api/v1/audit", { key: keys.platform });
  ok(r.body.chain?.ok && r.body.entries.length > 30, `平台營運：稽核雜湊鏈完整（${r.body.entries?.length} 筆）`);
  ok((await s.call("GET", "/api/v1/audit", { key: keys.fantech })).body.entries.every((e) => e.actor === "fantech"), "租戶只看到自己的稽核紀錄");
  ok((await s.call("GET", "/api/v1/events", { key: keys.platform })).body.some((e) => e.type === "credential.issued"), "事件紀錄有 credential.issued");
  ok((await s.call("POST", "/api/v1/admin/backups", { key: keys.fantech })).status === 403, "租戶不能觸發備份 → 403");
  r = await s.call("POST", "/api/v1/admin/backups", { key: keys.platform });
  ok(r.status === 201 && r.body.backups >= 1 && r.body.archived > 10, `平台營運備份：${r.body.backups} 份備份、${r.body.archived} 份封存憑證`);
  const archived = s.app.store.archived();
  ok(archived.some((f) => f.startsWith("passport-")) && archived.some((f) => f.startsWith("statuslist-")), "每張發布的護照、每一版狀態清單都封存（以內容雜湊命名、不覆寫）");
  ok(fs.existsSync(path.join(dataDir, "state.json")) && !fs.readdirSync(dataDir).some((f) => f.endsWith(".tmp")), "state.json 以原子方式寫入（沒有殘留暫存檔）");
} catch (e) {
  failed++;
  console.error(e);
} finally {
  s.server.close();
}

section("重新啟動：資料都還在");
try {
  s = await start();
  ok(Object.keys(s.app.freshKeys).length === 0, "不會重新產生金鑰（沿用舊的）");
  ok((await s.call("GET", "/api/v1/demo/accounts")).status === 403, "沒開本機示範切換的伺服器 → 403");
  ok((await s.call("GET", "/api/v1/demo/api-keys")).status === 403, "沒開本機示範切換的伺服器 → 示範金鑰也 403");
  ok((await s.call("GET", "/api/v1/me", { key: keys.fantech })).body.id === "fantech", "舊的 API 金鑰照樣能用");
  const r = await s.call("GET", `/01/04712345000039/21/TX-0001`, { headers: { Accept: "application/json" } });
  ok(r.status === 200 && r.body.passport.credentialSubject.passportVersion === 2, "重啟前發布的護照（v2）照樣查得到");
  const vAfter = (await s.call("POST", "/api/v1/verify", { body: { credential: r.body.passport } })).body;
  ok(vAfter.checks.find((c) => c.key === "signature").status === "pass", "而且簽章仍然有效（代管金鑰從儲存還原）");
} catch (e) {
  failed++;
  console.error(e);
} finally {
  s.server.close();
}

section("給了 --public-url（tunnel）的伺服器");
try {
  s = await start({ publicUrl: "https://abc-def.trycloudflare.com", demoSwitch: true });
  ok(s.app.demoSwitch === false && (await s.call("GET", "/api/v1/demo/accounts")).status === 403 &&
    (await s.call("POST", "/api/v1/demo/switch", { body: { email: "admin@fantech.example" } })).status === 403, "公開網址不是 localhost → 伺服器強制關閉切換，本機請求也 403");
} catch (e) {
  failed++;
  console.error(e);
} finally {
  s.server.close();
}

section("流量限制");
try {
  s = await start({ rateLimit: { capacity: 3, perSecond: 0.1 } });
  const codes = [];
  for (let i = 0; i < 5; i++) codes.push((await s.call("GET", "/api/v1/health")).status);
  const last = await s.call("GET", "/api/v1/health");
  ok(codes.slice(0, 3).every((c) => c === 200) && codes.slice(3).every((c) => c === 429) && Number(last.headers.get("retry-after")) > 0, `超過額度 → 429 並附 Retry-After（${codes.join(",")}）`);
} catch (e) {
  failed++;
  console.error(e);
} finally {
  s.server.close();
}

fs.rmSync(dataDir, { recursive: true, force: true });
console.log(`\n${passed} 通過，${failed} 失敗`);
process.exit(failed ? 1 : 0);
