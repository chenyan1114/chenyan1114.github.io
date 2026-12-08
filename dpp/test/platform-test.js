/* Run: npm install (once), then npm run test:platform. Offline: the platform's own hosting serves every did.json
   and status list, the did:web resolver and ethers come from npm, and the audit anchoring talks to an in-memory EAS
   (test/fake-eas.js) instead of Sepolia.
   Loads the shared js/ files plus platform/js/services.js and seed.js into one vm context (no DOM; localStorage is
   a stub), seeds the demo data and replays the scenarios the platform UI demonstrates. */
"use strict";
const fs = require("fs");
const vm = require("vm");
const path = require("path");

const read = (f) => fs.readFileSync(path.join(__dirname, "..", f), "utf8");
let passed = 0, failed = 0;
function t(name, ok, detail = "") {
  ok ? passed++ : failed++;
  console.log(`${ok ? "PASS" : "FAIL"} ${name}${!ok && detail ? "\n     " + detail : ""}`);
}

function load() {
  const mem = new Map();
  const localStorage = {
    getItem: (k) => (mem.has(k) ? mem.get(k) : null),
    setItem: (k, v) => mem.set(k, String(v)),
    removeItem: (k) => mem.delete(k),
  };
  const ctx = vm.createContext({ crypto: globalThis.crypto, TextEncoder, TextDecoder, fetch, AbortController,
    setTimeout, clearTimeout, URL, Headers, Request, Response, atob, btoa, Blob, CompressionStream, DecompressionStream,
    console, localStorage, ethers: require("ethers").ethers });
  ctx.globalThis = ctx.window = ctx.self = ctx;
  for (const f of ["js/vc.js", "js/did-key.js", "js/did-web.js", "js/status.js", "js/did-ethr.js", "js/vc-ledger.js", "js/eas.js", "js/vp.js", "js/sd-jwt.js", "js/vc-engine.js", "js/dpp-engine.js",
    "platform/js/services.js", "platform/js/seed.js"]) {
    vm.runInContext(read(f), ctx, { filename: f });
  }
  // Top-level consts don't land on ctx, so pull the names under test out with a script
  const P = vm.runInContext(`({ Store, Hosting, Audit, KMS, Signer, DidService, StatusService, Trust, Issuance, Catalog,
    Passports, Verify, Access, Anchor, StatusLedger, Events, VcEngine, EAS, easSchemaUid, bootPlatform, SDJWT, ChainStatus, DppEngine,
    LEDGER, ledgerBindMessage, migratePlatform, sdJwtVerify, sdParts, sdDecodeJwt, verifyProof, buildVc, createProof, DID_METHODS, WEB, STATUS_BITS })`, ctx);
  P.WEB.importResolver = async () => [require("did-resolver"), require("web-did-resolver")];
  P.SDJWT.importLib = () => import("@sd-jwt/sd-jwt-vc"); // vm scripts can't import(); same version as the page's CDN copy
  P.mem = mem;
  P.ctx = ctx; // to replace globals such as sendEasTx
  return P;
}

const clone = (x) => JSON.parse(JSON.stringify(x));
const check = (res, key) => res.checks.find((c) => c.key === key);
const summary = (res) => res.checks.map((c) => `${c.key}:${c.status}(${c.detail})`).join(" | ");

(async () => {
  const P = load();
  const S = () => P.Store.state;
  await P.bootPlatform(() => {});

  /* ---------- Seed ---------- */
  t("[種子] 五個組織、各自的 did.json 都由平台代管",
    Object.values(S().orgs).length === 5 && Object.values(S().orgs).every((o) => P.Hosting.get(P.DidService.url(o))?.id === o.did));
  t("[種子] 稽核帳本雜湊鏈完整", (await P.Audit.verify()).ok);
  t("[種子] 寫入 localStorage", !!JSON.parse(P.mem.get(P.Store.key)).orgs.fantech);
  t("[事件通知] VC 引擎的事件記進平台（建立金鑰、簽發憑證）", ["key.created", "credential.issued"].every((x) => S().events.some((e) => e.type === x)) &&
    S().events.every((e) => e.at && e.type));

  const psu = Object.values(S().models).find((m) => m.category === "電子產品");
  const view = P.Passports.publicView(psu.gtin, "SN-0001");
  const passport = view.vc;
  const isoRec = (num) => Object.values(S().credentials).find((c) => c.kind === "iso" && c.vc.credentialSubject.certificateNumber === num);
  const qms = isoRec("TW-QMS-2026-0042");

  /* ---------- Consumer scan: the four questions ---------- */
  let res = await P.Verify.credential(passport);
  t("[掃碼] 已發布護照四項檢查全部通過", res.verdict === "valid" &&
    ["signature", "trust", "status", "validity"].every((k) => check(res, k)?.status === "pass"), summary(res));
  t("[掃碼] 信任鏈：範例科技 ← 平台", check(res, "trust").detail.includes("範例科技") && check(res, "trust").detail.includes("平台"));
  t("[掃碼] 引用的 ISO 證書摘要相符且有效", res.linked.length === 1 && res.linked[0].digestOk && res.linked[0].result.verdict === "valid");
  t("[掃碼] 護照只含公開欄位", passport.credentialSubject.attributes.every((a) => !/拆解|備品|符合性/.test(a.label)));
  t("[掃碼] 草稿單品（SN-0002）沒有可驗證的護照", P.Passports.publicView(psu.gtin, "SN-0002").vc === null);

  const tampered = clone(passport);
  tampered.credentialSubject.attributes[0].value += "（改）";
  res = await P.Verify.credential(tampered);
  t("[竄改] 改公開欄位 → 簽章失敗", check(res, "signature").status === "fail" && res.verdict === "invalid", summary(res));

  // Swap the stored certificate for an altered copy: the digest the passport signed no longer matches
  const original = qms.vc;
  qms.vc = { ...clone(original), credentialSubject: { ...original.credentialSubject, scope: "所有產品" } };
  res = await P.Verify.credential(passport);
  t("[竄改] 換掉引用的證書 → digestSRI 不符", res.linked[0].digestOk === false && res.verdict === "warning");
  qms.vc = original;

  /* ---------- Bitstring Status List ---------- */
  const bits = await P.StatusService.decode(await P.StatusService.encode([0, 9, P.STATUS_BITS - 1]));
  t("[狀態清單] 長度 131072 位元，索引 0 是第一個位元組的最左位",
    bits.length === P.STATUS_BITS / 8 && bits[0] === 0x80 && bits[1] === 0x40 && bits.at(-1) === 0x01);
  t("[狀態清單] encodedList 為 u 開頭的 base64url",
    /^u[A-Za-z0-9_-]+$/.test(P.Hosting.get(qms.vc.credentialStatus[0].statusListCredential).credentialSubject.encodedList));

  await P.Issuance.setStatus(qms.vc.id, "suspension", true);
  res = await P.Verify.credential(passport);
  t("[暫停] 驗證機構暫停 ISO 9001 → 護照變 ⚠，證書顯示已暫停", res.verdict === "warning" &&
    check(res.linked[0].result, "status").detail.includes("暫停") && P.Issuance.statusOf(qms.vc) === "suspended", summary(res.linked[0].result));
  await P.Issuance.setStatus(qms.vc.id, "suspension", false);
  t("[暫停] 恢復後回到 ✓", (await P.Verify.credential(passport)).verdict === "valid");

  const tqvAcc = Object.values(S().credentials).find((c) => c.kind === "accreditation" && c.holderOrg === "tqv");
  await P.StatusService.set([].concat(tqvAcc.vc.credentialStatus)[0], true);
  res = await P.Verify.credential(qms.vc);
  t("[信任鏈] 撤銷驗證機構的認可 → 它簽的證書信任鏈斷掉",
    check(res, "trust").status === "fail" && check(res, "trust").detail.includes("認可已被撤銷"), summary(res));
  await P.StatusService.set([].concat(tqvAcc.vc.credentialStatus)[0], false);
  t("[信任鏈] 恢復認可後證書回到 ✓", (await P.Verify.credential(qms.vc)).verdict === "valid");

  /* ---------- Trust registry ---------- */
  const keyM = P.DID_METHODS["did:key:"];
  const outsider = await keyM.generate(), subject = await keyM.generate();
  const outsiderVc = P.buildVc({ standard: "ISO 9001:2015", number: "X-1", scope: "x", org: "x", validFrom: "2026-01-01", validUntil: "2030-01-01" },
    outsider.did, subject.did);
  res = await P.Verify.credential({ ...outsiderVc, proof: await P.createProof(outsiderVc, outsider) });
  t("[信任鏈] 平台外的 did:key 發證者：簽章 ✓、信任 ✗",
    check(res, "signature").status !== "fail" && check(res, "trust").detail.includes("不在平台信任註冊處"), summary(res));

  const { proof: _, credentialStatus: __, ...isoBody } = clone(qms.vc);
  const selfIssued = await P.Signer.sign("fantech", { ...isoBody, id: "urn:uuid:" + crypto.randomUUID(), issuer: S().orgs.fantech.did });
  res = await P.Verify.credential(selfIssued);
  t("[信任鏈] 品牌商自己簽 ISO 證書 → 未被授權簽發這種憑證", check(res, "trust").detail.includes("未被授權"), summary(res));

  /* ---------- Expiry ---------- */
  const expired = await P.Issuance.issueIso("tqv", "fantech", { standard: "ISO 45001:2018", number: "OLD-1", scope: "x", validUntil: "2020-01-01" });
  res = await P.Verify.credential(expired);
  t("[有效期] 已過期的證書 → 有效期 ✗", check(res, "validity").status === "fail" && check(res, "validity").detail.includes("到期"));

  /* ---------- Authorised access (repairer) ---------- */
  const repairCred = P.Issuance.heldBy("repair", "repairer")[0];
  let req = P.Access.request();
  const vp = await P.Access.present("repair", req, [repairCred.vc.id]);
  let ex = await P.Access.exchange(vp, view.item.upi);
  t("[存取] 維修商出示 VP → 角色授權維修商，拿到受限欄位、沒有機關欄位", ex.ok && ex.role === "partner" &&
    ex.disclosed.restricted?.some((a) => a.key === "disassembly") && !ex.disclosed.authority, JSON.stringify(ex.steps));
  res = ex.ok ? await P.Verify.credential(ex.restricted) : { verdict: "none", checks: [] };
  t("[存取] 受限欄位是品牌商簽的 SD-JWT，可以驗證；機關欄位只剩摘要", res.verdict === "valid" && res.format === "dc+sd-jwt" &&
    res.disclosed === ex.disclosed.restricted.length && res.hidden >= 1, summary(res));
  ex = await P.Access.exchange(vp, view.item.upi);
  t("[存取] 同一份 VP 再送 → ChallengeReusedError", !ex.ok && ex.errors.includes("ChallengeReusedError"));

  ex = await P.Access.exchange(await P.Access.present("fantech", P.Access.request(), [qms.vc.id]), view.item.upi);
  t("[存取] 沒有維修商憑證 → AccessDenied", !ex.ok && ex.errors.includes("AccessDenied"));

  await P.Issuance.setStatus(repairCred.vc.id, "revocation", true);
  ex = await P.Access.exchange(await P.Access.present("repair", P.Access.request(), [repairCred.vc.id]), view.item.upi);
  t("[存取] 授權被品牌商撤銷 → 拒絕", !ex.ok && ex.errors.includes("AccessDenied"));
  await P.Issuance.setStatus(repairCred.vc.id, "revocation", false);

  /* ---------- Selective disclosure: SD-JWT VC ---------- */
  {
    const rec = P.Issuance.heldBy("repair", "repairer")[0];
    t("[SD-JWT] 授權憑證同時交付 SD-JWT 版本（同一個 id）", typeof rec.sdJwt === "string" &&
      P.sdDecodeJwt(P.sdParts(rec.sdJwt).jwt).payload.jti === rec.vc.id);
    const { disclosable } = await P.VcEngine.sdJwt.claims(rec.sdJwt);
    t("[SD-JWT] 可選擇揭露的欄位：name、authorizedBy、scope", disclosable.map((d) => d.path).sort().join() === "authorizedBy,name,scope");
    t("[SD-JWT] 不帶 KB-JWT 單獨驗證：四項檢查通過", (await P.Verify.credential(rec.sdJwt)).verdict === "valid");

    let req = P.Access.request();
    const pres = await P.Access.present("repair", req, [rec.vc.id], { format: "dc+sd-jwt", disclose: ["scope"] });
    t("[SD-JWT] 出示只帶一個揭露＋KB-JWT", P.sdParts(pres).disclosures.length === 1 && !!P.sdParts(pres).kb);
    let ex = await P.Access.exchange(pres, view.item.upi);
    t("[SD-JWT] 只揭露授權範圍 → 平台仍判定為合作夥伴，拿到受限欄位", ex.ok && ex.role === "partner" &&
      Object.keys(ex.presented).join() === "scope" && ex.disclosed.restricted?.length > 0, JSON.stringify(ex.steps));
    t("[SD-JWT] 平台的判定紀錄看不到名稱，只看到範圍", ex.steps.some((s) => s.label === "選擇性揭露" && s.detail.includes("scope") && !s.detail.includes("快修")));
    ex = await P.Access.exchange(pres, view.item.upi);
    t("[SD-JWT] 同一份出示再送 → ChallengeReusedError", !ex.ok && ex.errors.includes("ChallengeReusedError"));

    req = P.Access.request();
    ex = await P.Access.exchange(await P.Access.present("repair", { ...req, domain: "https://evil.example" }, [rec.vc.id], { format: "dc+sd-jwt", disclose: [] }), view.item.upi);
    t("[SD-JWT] 給別的驗證者的出示 → AudienceMismatchError", !ex.ok && ex.errors.includes("AudienceMismatchError"));

    // Add a disclosure the holder didn't choose after the KB-JWT was signed: sd_hash no longer matches
    req = P.Access.request();
    const p2 = await P.Access.present("repair", req, [rec.vc.id], { format: "dc+sd-jwt", disclose: ["scope"] });
    const nameDisc = P.sdParts(rec.sdJwt).disclosures.find((d) => Buffer.from(d, "base64url").toString().includes("\"name\""));
    const parts = p2.split("~");
    ex = await P.Access.exchange([parts[0], nameDisc, ...parts.slice(1)].join("~"), view.item.upi);
    t("[SD-JWT] 事後多塞一個揭露 → sd_hash 不符", !ex.ok && /sd_hash/.test(ex.steps[0].detail), ex.steps[0].detail);
    // Forge a disclosure: its digest is not in the signed JWT
    req = P.Access.request();
    const p3 = await P.Access.present("repair", req, [rec.vc.id], { format: "dc+sd-jwt", disclose: ["scope"] });
    const forged = Buffer.from(JSON.stringify(["c2FsdA", "scope", "所有品牌、所有產品"])).toString("base64url");
    const q = p3.split("~");
    ex = await P.Access.exchange([q[0], forged, ...q.slice(2)].join("~"), view.item.upi);
    t("[SD-JWT] 偽造揭露（改授權範圍）→ 拒絕", !ex.ok && ex.steps[0].ok === false, ex.steps[0].detail);
    // Someone else's key can't answer for the holder: the KB-JWT must verify with the cnf key
    req = P.Access.request();
    const kid = P.sdDecodeJwt(P.sdParts(rec.sdJwt).jwt).payload.cnf.kid;
    const thief = { ...P.KMS.signingKeys("fantech"), verificationMethod: kid };
    ex = await P.Access.exchange(await P.VcEngine.sdJwt.present(rec.sdJwt, ["scope"], { holderKeys: thief, request: req }), view.item.upi);
    t("[SD-JWT] 別人拿到這張 SD-JWT、用自己的金鑰簽 KB-JWT → 拒絕", !ex.ok && ex.steps[0].ok === false, ex.steps[0].detail);

    await P.Issuance.setStatus(rec.vc.id, "revocation", true);
    req = P.Access.request();
    ex = await P.Access.exchange(await P.Access.present("repair", req, [rec.vc.id], { format: "dc+sd-jwt", disclose: ["scope"] }), view.item.upi);
    t("[SD-JWT] 撤銷 W3C 版本 → SD-JWT 版本也失效（共用狀態清單）", !ex.ok && ex.errors.includes("AccessDenied") &&
      ex.steps.some((s) => !s.ok && s.detail.includes("撤銷")), JSON.stringify(ex.steps));
    await P.Issuance.setStatus(rec.vc.id, "revocation", false);

    const qmsSd = await P.Verify.credential(qms.sdJwt);
    t("[SD-JWT] ISO 證書的 SD-JWT：信任鏈、狀態、有效期都檢查", qmsSd.verdict === "valid" && check(qmsSd, "trust").detail.includes("台灣品質驗證"), summary(qmsSd));

    // The resolver discloses per role from the same restricted SD-JWT
    const v = P.Passports.latest(P.Passports.ofItem(view.item.upi));
    const bundle = { passport, restricted: v.restricted };
    const pub = await P.DppEngine.resolve(bundle, { role: "public", accept: "application/json" });
    const gov = await P.DppEngine.resolve(bundle, { role: "government", accept: "application/json" });
    const govRows = await P.DppEngine.disclosed(gov.body.restricted);
    t("[SD-JWT] Resolver：大眾拿不到受限 SD-JWT；機關拿到受限＋機關兩層", pub.body.restricted === null &&
      govRows.restricted?.length > 0 && govRows.authority?.some((a) => a.key === "conformity"));
    const html = await P.DppEngine.resolve(bundle, { role: "partner", accept: "text/html" });
    t("[SD-JWT] Resolver HTML：合作夥伴看到拆解步驟、看不到符合性聲明", html.body.includes("拆解步驟") && !html.body.includes("符合性聲明"));
  }

  /* ---------- Migration from version 1 state (restricted sections as separate VCs) ---------- */
  {
    const old = clone(S());
    old.version = 1;
    const p = Object.values(old.passports).find((x) => x.upi === view.item.upi), v = p.versions.at(-1);
    const sec = { id: "urn:uuid:" + crypto.randomUUID(), credentialSubject: { tier: "restricted", attributes: [{ key: "disassembly", label: "拆解步驟", value: "舊版內容" }] },
      credentialStatus: [].concat(passport.credentialStatus)[0] };
    old.credentials[sec.id] = { vc: sec, kind: "section", issuerOrg: "fantech" };
    v.sections = { restricted: sec.id };
    delete v.restricted;
    for (const c of Object.values(old.credentials)) delete c.sdJwt;
    const saved = S();
    P.Store.state = old;
    t("[遷移] 舊版資料：補上 SD-JWT、受限分段轉成一張 SD-JWT", (await P.migratePlatform()) && old.version === 2 && !v.sections &&
      (await P.DppEngine.disclosed(await P.DppEngine.disclose(v.restricted, "partner"))).restricted?.[0]?.value === "舊版內容" &&
      Object.values(old.credentials).filter((c) => c.kind === "repairer" || c.kind === "iso").every((c) => typeof c.sdJwt === "string"));
    t("[遷移] 已是新版就不再動", (await P.migratePlatform()) === false);
    P.Store.state = saved;
  }

  /* ---------- Catalog and publishing ---------- */
  t("[GTIN] 13 碼補成 14 碼", P.Catalog.gtin14("4712345000039") === "04712345000039");
  t("[GTIN] 檢查碼錯誤會被擋", (() => { try { P.Catalog.gtin14("4712345000038"); return false; } catch (e) { return e.message.includes("檢查碼"); } })());
  const model = P.Catalog.addModel("fantech", { gtin: "4712345000039", name: "測試型號", category: "電池" });
  const item = await P.Catalog.addItem("fantech", { gtin: model.gtin, serial: "T-1" });
  const pp = P.Passports.ofItem(item.upi);
  const published = await P.Passports.publish(pp.id);
  t("[發布] 新單品發布護照 → 註冊處識別碼、驗證 ✓",
    /^EU-DPP-[0-9A-F]{10}$/.test(published.credentialSubject.registrationId) && (await P.Verify.credential(published)).verdict === "valid");
  const v2 = await P.Passports.publish(pp.id);
  t("[發布] 再發布 → 第 2 版，註冊處識別碼不變",
    v2.credentialSubject.passportVersion === 2 && v2.credentialSubject.registrationId === published.credentialSubject.registrationId);

  /* ---------- Reload from storage ---------- */
  P.Store.save();
  P.KMS.handles.clear();
  P.Hosting.files.clear();
  P.Store.state = null;
  await P.bootPlatform(() => {});
  t("[重新載入] 從 localStorage 還原後護照仍驗證 ✓", (await P.Verify.credential(passport)).verdict === "valid");
  t("[重新載入] 還原的金鑰仍能簽章", (await P.Verify.credential(await P.Passports.publish(pp.id))).verdict === "valid");

  /* ---------- Key rotation and revocation ---------- */
  const oldKey = P.KMS.activeKey("fantech").id;
  const newKey = await P.DidService.rotate("fantech");
  t("[金鑰] 輪替後舊護照仍可驗證（舊金鑰留在 DID 文件）", (await P.Verify.credential(passport)).verdict === "valid");
  t("[事件通知] 輪替發出 key.rotated（舊金鑰退役、新金鑰啟用）", S().events.some((e) => e.type === "key.rotated" && e.retired === oldKey && e.active === newKey.id));
  const afterRotate = await P.Passports.publish(pp.id);
  t("[金鑰] 新護照用新金鑰簽", afterRotate.proof.verificationMethod === newKey.id && newKey.id !== oldKey);
  await P.DidService.revoke(oldKey);
  res = await P.Verify.credential(passport);
  t("[金鑰] 撤銷舊金鑰 → 舊護照簽章 ✗", check(res, "signature").status === "fail", summary(res));
  res = await P.Verify.credential(afterRotate);
  t("[金鑰] 新金鑰簽的護照不受影響", res.verdict === "valid", summary(res));

  /* ---------- Audit ledger ---------- */
  t("[稽核] 所有操作後帳本仍完整", (await P.Audit.verify()).ok);
  const entry = S().audit[4], saved = entry.target;
  entry.target = "（被改過）";
  const broken = await P.Audit.verify();
  t("[稽核] 改第 5 筆 → 雜湊鏈在第 5 筆斷掉", !broken.ok && broken.brokenAt === 5);
  entry.target = saved;
  t("[稽核] 改回後恢復完整", (await P.Audit.verify()).ok);

  /* ---------- Anchoring the audit chain head (EAS, here an in-memory contract) ---------- */
  {
    const e = P.ctx.ethers;
    const { createFakeEas } = require("./fake-eas.js");
    const fake = createFakeEas(e);
    P.EAS.reader = () => fake.reader;
    P.ctx.sendEasTx = fake.send;
    const wallet = { address: e.Wallet.createRandom().address };
    t("[錨定] 還沒錨定時，所有紀錄都算「尚未錨定」", P.Anchor.pending() === S().audit.length);
    const before = S().audit.length;
    const a1 = await P.Anchor.anchor(wallet);
    const onChain = fake.atts.get(a1.uid);
    const [head, seq] = e.AbiCoder.defaultAbiCoder().decode(["bytes32", "uint64"], onChain.data);
    t("[錨定] 一筆 attestation 寫入目前鏈頭（雜湊＋序號），schema 自動註冊",
      a1.seq === before && head === "0x" + S().audit[before - 1].hash && Number(seq) === before &&
      onChain.schema === P.easSchemaUid("anchor") && fake.schemas.has(P.easSchemaUid("anchor")) && onChain.revocable === false);
    t("[錨定] 錨定本身記進稽核帳本，之後只剩 1 筆未錨定", S().audit.at(-1).action === "錨定上鏈" && P.Anchor.pending() === 1);
    const platformDoc = P.Hosting.get(P.DidService.url(S().orgs.platform));
    t("[錨定] 錨定帳戶公布在平台的 did.json", platformDoc.service?.[0]?.serviceEndpoint === `eip155:11155111:${wallet.address}` &&
      P.Anchor.publishedAccount() === wallet.address);
    let r = await P.Anchor.verify();
    t("[錨定] 對照鏈上 → 一致", r.ok && r.results[0].status === "pass", JSON.stringify(r.results));

    let err = "";
    try { await P.Anchor.anchor({ address: e.Wallet.createRandom().address }); } catch (x) { err = x.message; }
    t("[錨定] 換一個帳戶錨定被拒", err.includes("錨定帳戶是"), err);

    const entry = S().audit[4], saved = entry.target;
    entry.target += "（被改過）";
    r = await P.Anchor.verify();
    t("[錨定] 偷改第 5 筆（沒重算）→ 錨定驗證失敗", !r.ok && r.results[0].detail.includes("第 5 筆被改過"), JSON.stringify(r.results));
    err = "";
    try { await P.Anchor.anchor(wallet); } catch (x) { err = x.message; }
    t("[錨定] 雜湊鏈斷掉時拒絕錨定", err.includes("斷掉"), err);
    entry.target = saved;

    const backup = clone(S().audit);
    S().audit[4].target += "（被改過）";
    await P.Audit.rehashFrom(4);
    t("[錨定] 改第 5 筆並重算整條鏈 → 雜湊鏈本身看不出來", (await P.Audit.verify()).ok);
    r = await P.Anchor.verify();
    t("[錨定] …但和鏈上錨定一比就失敗", !r.ok && r.results[0].detail.includes("重算過"), JSON.stringify(r.results));
    S().audit = clone(backup);
    S().audit.length = 3;
    r = await P.Anchor.verify();
    t("[錨定] 刪掉後面的紀錄 → 失敗", !r.ok && r.results[0].detail.includes("少於"), JSON.stringify(r.results));
    S().audit = backup;
    t("[錨定] 還原後一致", (await P.Anchor.verify()).ok);

    /* ---------- Status lists anchored on chain: rollback and swapped lists ---------- */
    const certStatus = (rec) => [].concat(rec.vc.credentialStatus).find((x) => x.statusPurpose === "suspension");
    const statusOf = async (vc) => check(await P.Verify.credential(vc), "status");
    let st = await statusOf(qms.vc);
    t("[清單錨定] 有錨定帳戶但清單還沒錨定 → 注意", st.status === "warn" && st.detail.includes("還沒錨定上鏈"), st.detail);
    const n1 = (await P.StatusLedger.pending()).length;
    t("[清單錨定] 一筆交易錨定所有清單（multiAttest）", (await P.StatusLedger.anchor(wallet)) === n1 && n1 >= 3 &&
      new Set(Object.values(S().listAnchors).map((v) => v[0].tx)).size === 1 && (await P.StatusLedger.pending()).length === 0);
    st = await statusOf(qms.vc);
    t("[清單錨定] 拿到的清單 = 鏈上最新版 → 通過", st.status === "pass" && st.detail.includes("與鏈上最新錨定一致"), st.detail);
    let err2 = "";
    try { await P.StatusLedger.anchor(wallet); } catch (x) { err2 = x.message; }
    t("[清單錨定] 沒有新版本時不送交易", err2.includes("都已錨定"), err2);

    await P.Issuance.setStatus(qms.vc.id, "suspension", true);
    st = await statusOf(qms.vc);
    t("[清單錨定] 暫停後清單更新、還沒錨定 → 仍判暫停（失敗）", st.status === "fail" && st.detail.includes("暫停"), st.detail);
    st = await statusOf(isoRec("TW-EMS-2026-0117").vc);
    t("[清單錨定] 同一份清單上的其他證書 → 注意「更新後還沒錨定」", st.status === "warn" && st.detail.includes("還沒錨定"), st.detail);
    t("[清單錨定] 只有變動的清單需要再錨定", (await P.StatusLedger.anchor(wallet)) === 1);
    const list = Object.values(S().statusLists).find((l) => l.url === certStatus(qms).statusListCredential);
    P.Hosting.put(list.url, list.versions.at(-2)); // the host serves the version from before the suspension
    st = await statusOf(qms.vc);
    t("[清單錨定] 回滾：拿撤銷前的舊清單給驗證者 → 失敗（不再誤判有效）", st.status === "fail" && st.detail.includes("回滾"), st.detail);
    const forged = clone(list.vc);
    forged.validFrom = "2026-01-01T00:00:00Z";
    P.Hosting.put(list.url, forged);
    st = await statusOf(qms.vc);
    t("[清單錨定] 和任何錨定版本都不同的清單 → 失敗", st.status === "fail", st.detail);
    P.Hosting.put(list.url, list.vc);
    st = await statusOf(qms.vc);
    t("[清單錨定] 還原最新清單 → 判暫停（依鏈上最新版）", st.status === "fail" && st.detail.includes("暫停"), st.detail);
    await P.Issuance.setStatus(qms.vc.id, "suspension", false);
    await P.StatusLedger.anchor(wallet);
    st = await statusOf(qms.vc);
    t("[清單錨定] 恢復並錨定後 → 有效且與鏈上最新一致", st.status === "pass" && st.detail.includes("與鏈上最新錨定一致"), st.detail);
    P.StatusLedger.cache = null;
    P.EAS.reader = () => { throw new Error("RPC down"); };
    st = await statusOf(qms.vc);
    t("[清單錨定] 讀不到鏈 → 注意，不判失敗", st.status === "warn" && st.detail.includes("讀不到鏈上錨定"), st.detail);
    P.EAS.reader = () => fake.reader;
    P.StatusLedger.cache = null;

    const a2 = await P.Anchor.anchor(wallet);
    t("[錨定] 再錨定一次：只多一筆交易，涵蓋新的紀錄", P.Anchor.list().length === 2 && a2.seq > a1.seq && a2.seq === S().audit.length - 1 && (await P.Anchor.verify()).ok);
    P.EAS.reader = () => ({ attestation: async () => { throw new Error("RPC down"); }, close() {} });
    r = await P.Anchor.verify();
    t("[錨定] 讀不到鏈 → 標示注意，不判失敗", r.results.every((x) => x.status === "warn"), JSON.stringify(r.results));
    P.EAS.reader = () => fake.reader;
    P.Store.save();
    P.Store.state = null;
    P.KMS.handles.clear();
    P.Hosting.files.clear();
    await P.bootPlatform(() => {});
    t("[錨定] 重新載入後錨定紀錄還在、仍一致", P.Anchor.list().length === 2 && (await P.Anchor.verify()).ok &&
      P.Hosting.get(P.DidService.url(S().orgs.platform)).service?.length === 1);

    /* ---------- VC history on chain, chosen at issuance (EAS here; ERC-1056 below) ---------- */
    P.ChainStatus.blockNumber = async () => 12080000;
    const cbWallet = e.Wallet.createRandom();
    const W = { address: cbWallet.address };
    err = "";
    try { await P.Issuance.issueIso("tqv", "fantech", { standard: "ISO 50001:2018", number: "CHAIN-0", scope: "x", validUntil: "2030-01-01", ledger: "eas" }); } catch (x) { err = x.message; }
    t("[鏈上狀態] 沒綁定帳戶就選上鏈 → 拒絕", err.includes("綁定"));
    err = "";
    try { await P.ChainStatus.bind("tqv", cbWallet.address, await e.Wallet.createRandom().signMessage(P.ChainStatus.message("tqv", cbWallet.address))); } catch (x) { err = x.message; }
    t("[鏈上狀態] 同意書不是該帳戶簽的 → 拒絕綁定", err.includes("不是"));
    await P.ChainStatus.bind("tqv", cbWallet.address, await cbWallet.signMessage(P.ChainStatus.message("tqv", cbWallet.address)));
    const tqvDoc = P.Hosting.get(P.DidService.url(S().orgs.tqv));
    t("[鏈上狀態] 綁定後帳戶公布在驗證機構的 did.json（DppLedgerAccount）",
      tqvDoc.service?.some((x) => x.type === "DppLedgerAccount" && x.serviceEndpoint.includes(`eip155:11155111:${cbWallet.address}`)));

    const chainVc = await P.Issuance.issueIso("tqv", "fantech", { standard: "ISO 50001:2018", number: "CHAIN-1", scope: "能源管理", validUntil: "2030-01-01", ledger: "eas" });
    const chainEntry = [].concat(chainVc.credentialStatus)[0];
    t("[鏈上狀態] 選 EAS → credentialStatus 指向 EAS 與綁定帳戶，沒有狀態清單", [].concat(chainVc.credentialStatus).length === 1 &&
      chainEntry.type === "EasVcStatus2026" && chainEntry.account === cbWallet.address && P.Issuance.statusOf(chainVc) === "chain");
    res = await P.Verify.credential(chainVc);
    t("[鏈上狀態] 還沒登記簽發 → 狀態 ⚠", check(res, "status").status === "warn" && check(res, "status").detail.includes("沒有"), summary(res));
    err = "";
    try { await P.ChainStatus.record(chainVc.id, "issued", { address: e.Wallet.createRandom().address }); } catch (x) { err = x.message; }
    t("[鏈上狀態] 別的帳戶不能代寫", err.includes(cbWallet.address));
    await P.ChainStatus.record(chainVc.id, "issued", W);
    res = await P.Verify.credential(chainVc);
    t("[鏈上狀態] 登記簽發後 → 狀態 ✓（讀鏈、核對帳戶公布在 did.json）", check(res, "status").status === "pass" && res.verdict === "valid", summary(res));
    await P.ChainStatus.record(chainVc.id, "suspended", W);
    res = await P.Verify.credential(chainVc);
    t("[鏈上狀態] 暫停 → ✗", check(res, "status").status === "fail" && check(res, "status").detail.includes("暫停"), summary(res));
    await P.ChainStatus.record(chainVc.id, "reinstated", W);
    t("[鏈上狀態] 恢復 → ✓", (await P.Verify.credential(chainVc)).verdict === "valid");
    const chainRec = S().credentials[chainVc.id];
    t("[鏈上狀態] SD-JWT 版本讀同一條鏈上紀錄（不比對內容雜湊）", (await P.Verify.credential(chainRec.sdJwt)).verdict === "valid");
    err = "";
    try { await P.Issuance.setStatus(chainVc.id, "revocation", true); } catch (x) { err = x.message; }
    t("[鏈上狀態] 鏈上憑證不能用狀態清單改", err.includes("鏈上"));
    t("[鏈上狀態] 每筆鏈上動作都進稽核帳本", ["鏈上簽發", "鏈上暫停", "鏈上恢復"].every((a) => S().audit.some((x) => x.action === a)) && chainRec.chainLog.length === 3);

    // An account the issuer never published can't speak for it, even with a valid-looking entry
    const rogue = e.Wallet.createRandom().address;
    const forgedEntry = { ...chainEntry, account: rogue };
    const { proof: _p, ...body } = clone(chainVc);
    const rogueVc = await P.Signer.sign("tqv", { ...body, id: "urn:uuid:" + crypto.randomUUID(), credentialStatus: forgedEntry });
    res = await P.Verify.credential(rogueVc);
    t("[鏈上狀態] 帳戶沒公布在發證者 did.json → ✗", check(res, "status").status === "fail" && check(res, "status").detail.includes("沒有公布"), summary(res));

    await P.ChainStatus.record(chainVc.id, "revoked", W);
    res = await P.Verify.credential(chainVc);
    t("[鏈上狀態] 撤銷 → ✗，之後不能再動", check(res, "status").status === "fail" &&
      (await P.ChainStatus.record(chainVc.id, "reinstated", W).then(() => false, (x) => x.message.includes("撤銷"))), summary(res));

    // ERC-1056: setAttribute events under the bound account's own identity (in-memory registry)
    const events = [];
    P.ctx.sendRegistryTx = async (w, method, [identity, name, value]) => {
      events.push({ type: "attribute", identity, name: e.decodeBytes32String(name), value: e.hexlify(value), block: 100 + events.length, logIndex: 0, time: 1794000000 + events.length });
      return { hash: "0x" + String(events.length).padStart(64, "0") };
    };
    P.LEDGER.read = async (address) => events.filter((x) => x.identity.toLowerCase() === address.toLowerCase());
    const brandWallet = e.Wallet.createRandom();
    await P.ChainStatus.bind("fantech", brandWallet.address, await brandWallet.signMessage(P.ChainStatus.message("fantech", brandWallet.address)));
    const repVc = await P.Issuance.issueRepairer("fantech", "repair", { scope: "鏈上授權", ledger: "erc1056" });
    t("[鏈上狀態] 選 ERC-1056 → EthrVcLedgerStatus2026 + 綁定帳戶", [].concat(repVc.credentialStatus)[0].type === "EthrVcLedgerStatus2026" &&
      [].concat(repVc.credentialStatus)[0].account === brandWallet.address);
    await P.ChainStatus.record(repVc.id, "issued", { address: brandWallet.address });
    t("[鏈上狀態] ERC-1056 登記簽發 → ✓", (await P.Verify.credential(repVc)).verdict === "valid" && events[0].identity === brandWallet.address);
    let req2 = P.Access.request();
    let ex2 = await P.Access.exchange(await P.Access.present("repair", req2, [repVc.id], { format: "dc+sd-jwt", disclose: ["authorizedBy"] }), view.item.upi);
    t("[鏈上狀態] 鏈上授權憑證的 SD-JWT 版本可拿去申請受限欄位", ex2.ok && ex2.role === "partner", JSON.stringify(ex2.steps));
    await P.ChainStatus.record(repVc.id, "revoked", { address: brandWallet.address });
    req2 = P.Access.request();
    ex2 = await P.Access.exchange(await P.Access.present("repair", req2, [repVc.id], { format: "dc+sd-jwt", disclose: ["authorizedBy"] }), view.item.upi);
    t("[鏈上狀態] 在鏈上撤銷授權 → 拒絕", !ex2.ok && ex2.errors.includes("AccessDenied"));
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  process.exitCode = failed ? 1 : 0;
})().catch((err) => { console.error(err); process.exitCode = 1; });
