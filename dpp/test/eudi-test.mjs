/* End-to-end test of the EUDI wallet bridge (server/): a simulated wallet built from the same
   OpenWallet Foundation libraries (test/wallet-sim.mjs) talks to the server over real HTTP.
   Run: node test/eudi-test.mjs  (no network needed; uses a temporary key directory) */
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import "reflect-metadata";
import * as x509 from "@peculiar/x509";
import { generateSalt } from "@sd-jwt/crypto-nodejs";
import { createApp } from "../server/app.mjs";
import { getListFromStatusListJWT } from "@owf/token-status-list";
import { compactVerify, importJWK } from "jose";
import { createWallet } from "./wallet-sim.mjs";

let passed = 0, failed = 0;
const ok = (cond, msg) => { if (cond) { passed++; console.log("  ✓", msg); } else { failed++; console.log("  ✗", msg); } };
const section = (t) => console.log(`\n[${t}]`);

const keyDir = fs.mkdtempSync(path.join(os.tmpdir(), "eudi-test-"));

/* Start one server instance on a free localhost port */
async function startServer(opts = {}) {
  const server = http.createServer();
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const publicUrl = `http://localhost:${server.address().port}`;
  const app = await createApp({ publicUrl, keyDir, ...opts });
  server.on("request", app.handler);
  return { server, app, publicUrl };
}
const api = async (base, p, body) => {
  const res = await fetch(base + p, body ? { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) } : {});
  return res.json();
};

const { holderJwk, sdjwt, receiveCredential, buildResponse, submit } = await createWallet();

const ISO = {
  certificationStandard: "ISO 9001:2015",
  certificateNumber: "TW-QMS-2026-0042",
  scope: "電子零件設計與製造",
  holderName: "範例科技股份有限公司",
  validUntil: "2029-10-23",
};

const { server, app, publicUrl } = await startServer();
let credential;
try {
  section("OID4VCI 簽發");
  const offer = await api(publicUrl, "/api/offers", ISO);
  ok(offer.credentialOffer.startsWith("openid-credential-offer://"), "建立 credential offer 連結");
  credential = await receiveCredential(offer.credentialOffer);
  ok(typeof credential === "string" && credential.split("~").length === 7, "錢包領到 SD-JWT VC（5 個可選擇揭露欄位）");
  const decoded = await sdjwt.decode(credential);
  ok(decoded.jwt.header.typ === "dc+sd-jwt", "typ = dc+sd-jwt");
  ok(JSON.stringify(decoded.jwt.payload.cnf.jwk.x) === JSON.stringify(holderJwk.x), "憑證綁定錢包金鑰（cnf.jwk）");
  ok((await api(publicUrl, `/api/offers/${offer.id}`)).status === "issued", "offer 狀態變成 issued");
  try {
    await receiveCredential(offer.credentialOffer);
    ok(false, "同一個預授權碼不能領第二次");
  } catch {
    ok(true, "同一個預授權碼不能領第二次");
  }

  for (const prefix of ["x509_san_dns", "x509_hash", "redirect_uri"]) {
    section(`OID4VP 出示成功（client_id 前綴 ${prefix}）`);
    const req = await api(publicUrl, "/api/presentations", { clientIdPrefix: prefix });
    ok(req.clientId.startsWith(prefix + ":"), `client_id = ${req.clientId.slice(0, 60)}`);
    const { request, resolved, authorizationResponsePayload } = await buildResponse(req.authorizationRequest, credential);
    ok(!!resolved.jar === prefix.startsWith("x509"), prefix.startsWith("x509") ? "請求物件（JAR）以 x5c 簽章，錢包驗證通過" : "redirect_uri 前綴：未簽章請求");
    const res = await submit(request, authorizationResponsePayload);
    ok(res.status === 200, "direct_post 回應被接受");
    const st = await api(publicUrl, `/api/presentations/${req.id}`);
    ok(st.status === "verified", "驗證者判定：verified");
    if (prefix === "x509_san_dns") {
      ok(st.report.claims.certificateNumber === ISO.certificateNumber, "揭露的證書編號正確");
      ok(!("holderName" in st.report.claims), "未被要求的 holderName 沒有揭露（選擇性揭露）");

      section("重放：同一份回應再送一次");
      const again = await submit(request, authorizationResponsePayload);
      const st2 = await api(publicUrl, `/api/presentations/${req.id}`);
      ok(again.status === 400 && st2.replayReport.errors.includes("ChallengeReusedError"), "ChallengeReusedError");
      ok(st2.status === "verified", "原本的驗證結果不受影響");
    }
  }

  section("全場共用 QR code：兩個人掃同一組 QR code");
  {
    const shared = await api(publicUrl, "/api/shared", { ...ISO, clientIdPrefix: "x509_san_dns" });
    ok(shared.offer.credentialOffer.includes("credential_offer_uri="), "領證 QR code 只放 credential_offer_uri");
    ok(shared.request.authorizationRequest.includes("request_uri="), "出示 QR code 只放 request_uri");
    const people = [await createWallet(), await createWallet()];
    const creds = [];
    for (const w of people) creds.push(await w.receiveCredential(shared.offer.credentialOffer));
    ok(creds.every(Boolean) && creds[0] !== creds[1], "兩個錢包各領到自己的憑證（每次掃描都換新的預授權碼）");
    const nonces = [];
    for (const [i, w] of people.entries()) {
      const { request, authorizationResponsePayload } = await w.buildResponse(shared.request.authorizationRequest, creds[i]);
      nonces.push(request.nonce);
      await w.submit(request, authorizationResponsePayload);
    }
    ok(nonces[0] !== nonces[1], "每次掃描都拿到不同的 nonce");
    const feed = await api(publicUrl, "/api/feed");
    ok(feed.issued.filter((o) => o.status === "issued").length === 2, "即時結果：已領證 2 人");
    ok(feed.presented.length === 2 && feed.presented.every((p) => p.status === "verified"), "即時結果：2 人出示都驗證通過");
    const icon = await fetch(`${publicUrl}/img/icon.png`);
    ok(icon.headers.get("content-type") === "image/png" && (await icon.arrayBuffer()).byteLength > 1000, "錢包圖示 /img/icon.png 可下載");
  }

  section("錯誤受眾：出示給別的驗證者");
  {
    const req = await api(publicUrl, "/api/presentations", {});
    const { request, authorizationResponsePayload } = await buildResponse(req.authorizationRequest, credential, { aud: "x509_san_dns:shop.example" });
    await submit(request, authorizationResponsePayload);
    const st = await api(publicUrl, `/api/presentations/${req.id}`);
    ok(st.status === "failed" && st.report.errors.includes("AudienceMismatchError"), "AudienceMismatchError");
  }

  section("錯誤 challenge：nonce 不是這次發的");
  {
    const req = await api(publicUrl, "/api/presentations", {});
    const { request, authorizationResponsePayload } = await buildResponse(req.authorizationRequest, credential, { nonce: "old-nonce" });
    await submit(request, authorizationResponsePayload);
    const st = await api(publicUrl, `/api/presentations/${req.id}`);
    ok(st.status === "failed" && st.report.errors.includes("ChallengeMismatchError"), "ChallengeMismatchError");
  }

  section("竄改：改掉揭露的欄位值");
  {
    const req = await api(publicUrl, "/api/presentations", {});
    const { request, authorizationResponsePayload } = await buildResponse(req.authorizationRequest, credential);
    const [pres] = authorizationResponsePayload.vp_token.iso_certificate;
    const parts = pres.split("~");
    const i = parts.findIndex((d) => d && Buffer.from(d, "base64url").toString().includes("TW-QMS"));
    parts[i] = Buffer.from(JSON.stringify([generateSalt(16), "certificateNumber", "FAKE-0001"])).toString("base64url");
    authorizationResponsePayload.vp_token.iso_certificate = [parts.join("~")];
    await submit(request, authorizationResponsePayload);
    const st = await api(publicUrl, `/api/presentations/${req.id}`);
    ok(st.status === "failed", "改過的 disclosure 驗證失敗（sd_hash／digest 不符）");
  }
  section("Token Status List：撤銷、暫停、恢復");
  {
    const { jwt } = await sdjwt.decode(credential);
    const sl = jwt.payload.status?.status_list;
    ok(Number.isInteger(sl?.idx) && sl.uri === `${publicUrl}/status/iso-certificates`, `憑證帶 status.status_list（idx ${sl?.idx}）`);
    const res = await fetch(sl.uri);
    const token = await res.text();
    const [h, pl] = token.split(".").slice(0, 2).map((x) => JSON.parse(Buffer.from(x, "base64url")));
    ok(res.headers.get("content-type") === "application/statuslist+jwt" && h.typ === "statuslist+jwt", "狀態清單是 statuslist+jwt");
    ok(pl.sub === sl.uri && pl.iss === publicUrl && pl.status_list.bits === 2 && pl.ttl > 0, "sub = 清單網址、iss = 發證者、每張 2 位元、有 ttl");
    const jwks = await api(publicUrl, "/.well-known/jwks.json");
    let sigOk = true;
    try { await compactVerify(token, await importJWK(jwks.keys[0], "ES256")); } catch { sigOk = false; }
    ok(sigOk, "清單由發證者的金鑰簽章");
    ok(getListFromStatusListJWT(token).getStatus(sl.idx) === 0, "這張憑證目前是 0（有效）");

    const present = async () => {
      const req = await api(publicUrl, "/api/presentations", {});
      const { request, authorizationResponsePayload } = await buildResponse(req.authorizationRequest, credential);
      await submit(request, authorizationResponsePayload);
      return api(publicUrl, `/api/presentations/${req.id}`);
    };
    let st = await present();
    ok(st.status === "verified" && st.report.passes.some((t) => t.includes("狀態清單：有效")), "出示時檢查狀態：有效");
    const setStatus = (status) => api(publicUrl, `/api/status/${offer.id}`, { status });
    ok((await setStatus("suspended")).credentialStatus === "suspended", "發證者暫停這張憑證");
    ok(getListFromStatusListJWT(await (await fetch(sl.uri)).text()).getStatus(sl.idx) === 2, "清單上變成 2（暫停）");
    st = await present();
    ok(st.status === "failed" && st.report.fails.some((t) => t.includes("暫停")), "暫停中 → 出示失敗");
    await setStatus("valid");
    st = await present();
    ok(st.status === "verified", "恢復 → 出示通過");
    ok((await setStatus("revoked")).credentialStatus === "revoked", "發證者撤銷這張憑證");
    st = await present();
    ok(st.status === "failed" && st.report.fails.some((t) => t.includes("撤銷")), "撤銷 → 出示失敗");
    const again = await setStatus("valid");
    ok(String(again.error_description).includes("無法恢復"), "撤銷無法恢復");
    ok((await api(publicUrl, `/api/offers/${offer.id}`)).credentialStatus === "revoked", "offer 查得到憑證狀態");
    ok(!!(await setStatus("bogus")).error, "不認得的狀態被拒");
  }
} catch (e) {
  failed++;
  console.error(e);
} finally {
  server.close();
}

section("Token Status List：重新啟動後撤銷紀錄還在");
if (credential) {
  const again = await startServer();
  try {
    const { jwt } = await sdjwt.decode(credential);
    ok(again.app.statusList.get(jwt.payload.status.status_list.idx) === "revoked", "status-list.json 保存在 keyDir，重啟後仍是 revoked");
  } catch (e) {
    failed++;
    console.error(e);
  } finally {
    again.server.close();
  }
}

section("發證身分綁定自己的網域（--issuer-id）");
if (credential) {
  const own = await startServer({ issuerId: "https://issuer.example" });
  try {
    const wallet = await createWallet();
    const shared = await api(own.publicUrl, "/api/shared", { ...ISO, clientIdPrefix: "x509_san_dns" });
    const cred = await wallet.receiveCredential(shared.offer.credentialOffer);
    const { jwt } = await wallet.sdjwt.decode(cred);
    ok(jwt.payload.iss === "https://issuer.example", "憑證的 iss 是自己的網域");
    const meta = await api(own.publicUrl, "/.well-known/jwt-vc-issuer");
    ok(meta.issuer === "https://issuer.example" && !("d" in meta.jwks.keys[0]), "要放到網域上的 jwt-vc-issuer：issuer 正確、只有公鑰");
    const sans = new x509.X509Certificate(jwt.header.x5c[0]).getExtension(x509.SubjectAlternativeNameExtension).names.items.map((n) => n.value);
    ok(sans.includes("issuer.example") && sans.includes("localhost"), `x5c 憑證同時涵蓋發證網域與後端網域（${sans.join("、")}）`);
    const { request, authorizationResponsePayload } = await wallet.buildResponse(shared.request.authorizationRequest, cred);
    await wallet.submit(request, authorizationResponsePayload);
    const [p] = (await api(own.publicUrl, "/api/feed")).presented;
    ok(p?.status === "verified" && p.report.passes.some((t) => t.includes("https://issuer.example")), "出示驗證通過，報告顯示發證單位");
  } catch (e) {
    failed++;
    console.error(e);
  } finally {
    own.server.close();
  }
}

section("過期：請求超過有效期限才回應");
if (credential) {
  const short = await startServer({ requestTtlMs: 300 });
  try {
    const req = await api(short.publicUrl, "/api/presentations", {});
    const { request, authorizationResponsePayload } = await buildResponse(req.authorizationRequest, credential);
    await new Promise((r) => setTimeout(r, 400));
    const res = await submit(request, authorizationResponsePayload);
    const st = await api(short.publicUrl, `/api/presentations/${req.id}`);
    ok(res.status === 400 && st.report.errors.includes("ChallengeExpiredError"), "ChallengeExpiredError");
  } catch (e) {
    failed++;
    console.error(e);
  } finally {
    short.server.close();
  }
}

fs.rmSync(keyDir, { recursive: true, force: true });
console.log(`\n${passed} 通過，${failed} 失敗`);
process.exit(failed ? 1 : 0);
