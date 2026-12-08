/* Run: npm install (once), then npm test. Needs Node 20+ and network access:
   ethers is fetched from the same CDN URL as index.html; the DID resolver comes from npm at the same version
   (Node can't import https URLs inside a vm context). Loads the page's own js/vc.js, js/did-key.js and
   js/did-ethr.js, js/vc-ledger.js (no DOM) and checks official vectors, legacy-format compatibility, DID resolution and tampering. */
"use strict";
const fs = require("fs");
const vm = require("vm");
const path = require("path");
const nodeCrypto = require("crypto");

const read = (f) => fs.readFileSync(path.join(__dirname, "..", f), "utf8"); // paths are relative to the repo root
let passed = 0, failed = 0;
function t(name, ok, detail = "") {
  ok ? passed++ : failed++;
  console.log(`${ok ? "PASS" : "FAIL"} ${name}${!ok && detail ? "\n     " + detail : ""}`);
}

async function loadScripts() {
  const html = read("index.html");
  const [, url, sri] = /<script src="(https:[^"]+ethers[^"]+)"\s+integrity="([^"]+)"/.exec(html);
  const src = Buffer.from(await (await fetch(url)).arrayBuffer());
  t("ethers CDN 檔案符合 index.html 的 SRI", "sha512-" + nodeCrypto.createHash("sha512").update(src).digest("base64") === sri);
  const ctx = vm.createContext({ crypto: globalThis.crypto, TextEncoder, TextDecoder, fetch, AbortController,
    setTimeout, clearTimeout, URL, Headers, Request, Response, atob, btoa, Blob, CompressionStream, DecompressionStream, console });
  ctx.globalThis = ctx.window = ctx.self = ctx;
  vm.runInContext(src.toString("utf8"), ctx, { filename: "ethers.umd.min.js" });
  for (const f of ["js/vc.js", "js/did-key.js", "js/did-web.js", "js/status.js", "js/did-ethr.js", "js/vc-ledger.js", "js/eas.js", "js/vp.js", "js/sd-jwt.js", "js/vc-engine.js", "js/dpp-engine.js"]) vm.runInContext(read(f), ctx, { filename: f });
  // Top-level consts don't land on ctx, so pull the names under test out with a script
  const L = vm.runInContext("({ jcs, sha256, base58btcDecode, createProof, verifyProof, verifyVc, buildVc, DID_METHODS, SUITES, ETHR, WEB, didWebFromDomain, packVc, unpackVc, buildVp, signVp, verifyVp, Verifier, ethers, verifyStatus, LEDGER, ledgerStatusEntry, vcStatusKey, vcDigest, vcLedgerState, ledgerRefusal, recordVcEvent, describeLedgerEvent, EAS, easSchemaUid, easSchemaUidOf, easReader, easStatusEntry, easVcState, easRecordVcEvent, easEnsureSchema, easEncode, easDecode, STATUS, statusEncode, statusDecode, statusBit, statusIndices, statusListUrl, statusEntries, buildStatusListVc, updateStatus, VcEngine, DppEngine, SDJWT, sdJwtIssue, sdJwtFromVc, sdJwtPresent, sdJwtVerify, sdJwtClaims, sdJwtAnatomy, sdFrame, sdParts, sdDecodeJwt, ledgerAccount, ledgerAccountService, ledgerBindMessage, report })", ctx);
  L.ctx = ctx; // to replace globals such as sendRegistryTx

  // The page imports the resolvers from a CDN; tests use the npm copies and check the versions match
  const npmVersions = [...L.ETHR.resolverModules, ...L.WEB.resolverModules].map((u) => {
    const [, name, ver] = /npm\/(.+)@([^/]+)\/\+esm$/.exec(u);
    return [name, ver, JSON.parse(read(`node_modules/${name}/package.json`)).version];
  });
  t("CDN 解析器版本 = npm 測試版本", npmVersions.every(([, a, b]) => a === b), JSON.stringify(npmVersions));
  L.ETHR.importResolver = async () => [require("did-resolver"), require("ethr-did-resolver")];
  L.WEB.importResolver = async () => [require("did-resolver"), require("web-did-resolver")];
  // Same for SD-JWT: vm scripts can't import(), so the npm copy stands in for the page's CDN module
  const [, sdName, sdVer] = /npm\/(.+)@([^/]+)\/\+esm$/.exec(L.SDJWT.module);
  t("CDN SD-JWT 函式庫版本 = npm 版本 = SDJWT.version", sdVer === L.SDJWT.version &&
    JSON.parse(read(`node_modules/${sdName}/package.json`)).version === sdVer, `${sdVer} / ${L.SDJWT.version}`);
  L.SDJWT.importLib = () => import(sdName);
  return L;
}

/* Fake resolver returning a fixed DID document, for states that would need on-chain writes (e.g. delegates) */
function stubResolver(docFor) {
  return async () => [
    { Resolver: class { async resolve(did) { return docFor(did); } } },
    { getResolver: () => ({}) },
  ];
}

const hex = (b) => Buffer.from(b).toString("hex");
const clone = (x) => JSON.parse(JSON.stringify(x));
const failsOf = (r) => r.fails.join(" | ");

(async () => {
  const L = await loadScripts();
  const keyM = L.DID_METHODS["did:key:"], ethrM = L.DID_METHODS["did:ethr:"];

  /* ---------- W3C vc-di-eddsa Appendix B.3 (eddsa-jcs-2022) test vector ---------- */
  const w3cDoc = {
    "@context": ["https://www.w3.org/ns/credentials/v2", "https://www.w3.org/ns/credentials/examples/v2"],
    id: "urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33",
    type: ["VerifiableCredential", "AlumniCredential"],
    name: "Alumni Credential",
    description: "A minimum viable example of an Alumni Credential.",
    issuer: "https://vc.example/issuers/5678",
    validFrom: "2023-01-01T00:00:00Z",
    credentialSubject: { id: "did:example:abcdefgh", alumniOf: "The School of Examples" },
  };
  const w3cDid = "did:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2";
  t("JCS(官方文件) 逐字等於官方正規字串", L.jcs(w3cDoc) ===
    '{"@context":["https://www.w3.org/ns/credentials/v2","https://www.w3.org/ns/credentials/examples/v2"],"credentialSubject":{"alumniOf":"The School of Examples","id":"did:example:abcdefgh"},"description":"A minimum viable example of an Alumni Credential.","id":"urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33","issuer":"https://vc.example/issuers/5678","name":"Alumni Credential","type":["VerifiableCredential","AlumniCredential"],"validFrom":"2023-01-01T00:00:00Z"}');
  t("SHA-256(文件) 等於官方 59b7cb62…", hex(await L.sha256(L.jcs(w3cDoc))) === "59b7cb6251b8991add1ce0bc83107e3db9dbbab5bd2c28f687db1a03abc92f19");

  // secretKeyMultibase = z + base58(0x8026 + 32-byte seed); wrap the seed in PKCS#8 for WebCrypto
  const seed = L.base58btcDecode("3u2en7t5LR2WtQH5PfFqMqwVHBeXouLzo6haApm8XHqvjxq").slice(2);
  const pkcs8 = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]);
  const privateKey = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, true, ["sign"]);
  const jwk = await crypto.subtle.exportKey("jwk", privateKey);
  t("官方私鑰推導的公鑰 = 官方 did:key", hex(Buffer.from(jwk.x, "base64url")) === hex(keyM.parse(w3cDid).pub));
  const w3cProof = await L.createProof(w3cDoc, { did: w3cDid, cryptosuite: "eddsa-jcs-2022", privateKey }, "2023-02-24T23:36:38Z");
  t("createProof 重現官方 proofValue", w3cProof.proofValue ===
    "z2HnFSSPPBzR36zdDgK8PbEHeXbR56YF24jwMpt3R1eHXQzJDMWS93FCzpvJpwTWd3GAVFuUfjoJdcnTMuVor51aX", w3cProof.proofValue);
  const w3cR = await L.verifyProof({ ...w3cDoc, proof: w3cProof });
  t("官方向量：簽名通過，但 issuer 是 URL 故報不一致（預期行為）",
    w3cR.passes.some((p) => p.startsWith("Ed25519 簽名驗證通過")) || w3cR.fails.length === 1 && /issuer 不一致/.test(w3cR.fails[0]), failsOf(w3cR));

  /* ---------- JCS edge cases ---------- */
  const throws = (f) => { try { f(); return false; } catch { return true; } };
  t("JCS 拒絕孤立 surrogate／NaN／undefined", throws(() => L.jcs("\ud800")) && throws(() => L.jcs(NaN)) && throws(() => L.jcs({ a: undefined })));
  t("JCS 鍵以 UTF-16 排序、非 ASCII 原樣保留", L.jcs({ "é": 1, b: [true, null], a: "中\n" }) === '{"a":"中\\n","b":[true,null],"é":1}');

  /* ---------- Both DID methods: issue, verify, tamper ---------- */
  const form = { standard: "ISO 9001:2015", number: "TW-2026-QA-0891", scope: "Design and manufacture of electronic components", holderName: "Acme", validUntil: "2029-09-16" };
  for (const m of [keyM, ethrM]) {
    const issuer = await m.generate(), holder = await m.generate();
    const vc = L.buildVc(form, issuer.did, holder.did);
    t(`[${issuer.cryptosuite}] 未簽名 VC 結構檢查無錯誤`, L.verifyVc(vc).fails.length === 0, failsOf(L.verifyVc(vc)));
    const signed = { ...vc, proof: await L.createProof(vc, issuer) };
    const r = await L.verifyProof(signed, { rpcUrl: L.ETHR.defaultRpc });
    t(`[${issuer.cryptosuite}] 現簽現驗通過`, r.fails.length === 0, failsOf(r));
    if (r.warns.length) console.log("     提醒：" + r.warns.join(" | "));

    const tampered = [
      ["改 claim", (v) => { v.credentialSubject.scope += "!"; }],
      ["改 proof options 的 created", (v) => { v.proof.created = "2020-01-01T00:00:00Z"; }],
      ["加欄位", (v) => { v.extra = 1; }],
      ["刪 proof 內 @context", (v) => { delete v.proof["@context"]; }],
      ["換 issuer", (v) => { v.issuer = holder.did; v.proof.verificationMethod = holder.did + "#" + L.SUITES[issuer.cryptosuite].fragment(holder.did); }],
    ];
    for (const [name, mutate] of tampered) {
      const v = clone(signed);
      mutate(v);
      t(`[${issuer.cryptosuite}] 竄改「${name}」→ 驗證失敗`, (await L.verifyProof(v, { rpcUrl: L.ETHR.defaultRpc })).fails.length > 0);
    }
  }

  /* ---------- did:ethr specifics ---------- */
  const e = L.ethers;
  const issuer = await ethrM.generate();
  const vc = L.buildVc(form, issuer.did, (await ethrM.generate()).did);
  const signed = { ...vc, proof: await L.createProof(vc, issuer) };
  const offline = await L.verifyProof(signed, { rpcUrl: "https://invalid.example.invalid" });
  t("[ethr] RPC 連不上 → 降級離線驗證仍通過並提醒", offline.fails.length === 0 && offline.warns.some((w) => w.includes("無法從 Sepolia 解析")), failsOf(offline) + " / " + offline.warns.join(" | "));

  const raw = L.base58btcDecode(signed.proof.proofValue.slice(1));
  const highS = e.getBytes(e.concat([raw.slice(0, 32), e.toBeHex(e.N - e.toBigInt(raw.slice(32, 64)), 32), e.toBeHex(raw[64] ^ 1)]));
  const mal = clone(signed);
  mal.proof.proofValue = "z" + e.encodeBase58(highS);
  t("[ethr] high-S 可延展簽名被拒", (await L.verifyProof(mal, {})).fails.some((f) => f.includes("low-S")));

  const addr = issuer.did.split(":")[3];
  const i = [...addr.slice(2)].findIndex((c) => /[a-f]/i.test(c)) + 2;
  const flipped = addr.slice(0, i) + (addr[i] === addr[i].toUpperCase() ? addr[i].toLowerCase() : addr[i].toUpperCase()) + addr.slice(i + 1);
  t("[ethr] EIP-55 校驗碼被改 → 拒絕", throws(() => ethrM.parse("did:ethr:sepolia:" + flipped)));
  t("[ethr] 全小寫地址可接受", ethrM.parse("did:ethr:sepolia:" + addr.toLowerCase()).address === addr);
  t("[ethr] mainnet DID 被拒", throws(() => ethrM.parse("did:ethr:" + addr)));
  t("[ethr] chainId 形式 0xaa36a7 可接受", ethrM.parse("did:ethr:0xaa36a7:" + addr).address === addr);

  /* ---------- did:ethr resolution against real Sepolia DIDs (public chain data) ---------- */
  const RPC = L.ETHR.defaultRpc;
  const real = {
    delegated: "did:ethr:sepolia:0xdA1B435Cdc39C05901B02cB0f793e924b2D67750",   // has #delegate-1 and #delegate-2
    deactivated: "did:ethr:sepolia:0xd773C0E52f7734e773f1F847EDBBef0127301C3C", // owner set to 0x0
    ownerMoved: "did:ethr:sepolia:0x39d27624a7a517F977ccD495E41d2472Ef480847",  // owner transferred
  };
  const res = await ethrM.resolve(real.delegated, { rpcUrl: RPC });
  const am = (res.didDocument?.assertionMethod ?? []).map((a) => String(a.id ?? a).split("#")[1]);
  t("[解析] 真實 DID 的委派金鑰出現在 assertionMethod", am.includes("delegate-1") && am.includes("delegate-2"),
    JSON.stringify(res.didResolutionMetadata) + " " + am);

  // Sign as these DIDs with random keys: verification must fail, for the right reason
  const forge = async (did, fragment) => {
    const k = await ethrM.generate();
    const v = L.buildVc(form, did, issuer.did);
    const signedV = { ...v, proof: await L.createProof(v, { ...k, did, verificationMethod: `${did}#${fragment}` }) };
    return L.verifyProof(signedV, { rpcUrl: RPC });
  };
  let fr = await forge(real.delegated, "delegate-1");
  t("[解析] 冒用他人的 #delegate-1 → 地址不符而失敗", fr.fails.some((f) => f.includes("≠ #delegate-1")), failsOf(fr));
  fr = await forge(real.delegated, "delegate-9");
  t("[解析] 不存在的 #delegate-9 → 失敗", fr.fails.some((f) => f.includes("沒有 #delegate-9")), failsOf(fr));
  fr = await forge(real.deactivated, "controller");
  t("[解析] 已停用的 DID → 失敗", fr.fails.some((f) => f.includes("停用")), failsOf(fr));
  fr = await forge(real.ownerMoved, "controller");
  t("[解析] owner 已轉移：原地址的鑰匙不再有效，並提醒新 owner",
    fr.fails.some((f) => f.includes("≠ #controller")) && fr.warns.some((w) => w.includes("轉移")), failsOf(fr));

  // The positive delegate path needs an on-chain addDelegate, so simulate the chain state with a fake resolver
  const owner = await ethrM.generate(), delegate = await ethrM.generate();
  const delegateAddr = delegate.did.split(":")[3];
  const docWith = (withDelegate) => (did) => {
    const ctrl = { id: did + "#controller", type: "EcdsaSecp256k1RecoveryMethod2020", controller: did, blockchainAccountId: `eip155:11155111:${did.split(":")[3]}` };
    const del = { id: did + "#delegate-1", type: "EcdsaSecp256k1RecoveryMethod2020", controller: did, blockchainAccountId: `eip155:11155111:${delegateAddr}` };
    const vms = withDelegate ? [ctrl, del] : [ctrl];
    return { didDocument: { id: did, verificationMethod: vms, assertionMethod: vms.map((m) => m.id) }, didDocumentMetadata: { versionId: "1", updated: "stub" }, didResolutionMetadata: {} };
  };
  const vcD = L.buildVc(form, owner.did, issuer.did);
  const signedD = { ...vcD, proof: await L.createProof(vcD, { ...delegate, did: owner.did, verificationMethod: owner.did + "#delegate-1" }) };
  t("[委派] proof 的 verificationMethod 為 #delegate-1", signedD.proof.verificationMethod.endsWith("#delegate-1"));
  const realImport = L.ETHR.importResolver;
  L.ETHR.importResolver = stubResolver(docWith(true));
  fr = await L.verifyProof(signedD, { rpcUrl: "stub://with-delegate" });
  t("[委派] 鏈上已授權 → 委派金鑰簽的 VC 通過", fr.fails.length === 0, failsOf(fr));
  L.ETHR.importResolver = stubResolver(docWith(false));
  fr = await L.verifyProof(signedD, { rpcUrl: "stub://revoked" });
  t("[委派] 撤銷後 → 同一份 VC 失敗", fr.fails.some((f) => f.includes("沒有 #delegate-1")), failsOf(fr));
  L.ETHR.importResolver = realImport;

  /* ---------- Write ABI matches the deployed registry (staticCall simulates, sends nothing) ---------- */
  {
    const p = new e.JsonRpcProvider(RPC, L.ETHR.chainId, { staticNetwork: true });
    const reg = new e.Contract(L.ETHR.registry, L.ETHR.registryAbi, p);
    const me = (await ethrM.generate()).address, del = (await ethrM.generate()).address;
    const vk = e.encodeBytes32String(L.ETHR.delegateType);
    let ok = true, detail = "";
    try {
      await reg.addDelegate.staticCall(me, vk, del, 600, { from: me });
      await reg.revokeDelegate.staticCall(me, vk, del, { from: me });
    } catch (err) { ok = false; detail = err.shortMessage; }
    t("[合約] owner 模擬 addDelegate／revokeDelegate 不回滾（ABI 正確）", ok, detail);
    let reason = "";
    try { await reg.addDelegate.staticCall(me, vk, del, 600, { from: del }); } catch (err) { reason = err.reason; }
    t("[合約] 非 owner 呼叫 addDelegate 被拒（bad_actor）", reason === "bad_actor", reason);
    const name = e.encodeBytes32String(L.LEDGER.names.issued), val = e.concat([e.id("urn:uuid:x"), e.id("y")]);
    ok = true; detail = "";
    try { await reg.setAttribute.staticCall(me, name, val, L.LEDGER.validity, { from: me }); } catch (err) { ok = false; detail = err.shortMessage; }
    t("[合約] owner 模擬 setAttribute（VC 歷程上鏈）不回滾", ok, detail);
    reason = "";
    try { await reg.setAttribute.staticCall(me, name, val, L.LEDGER.validity, { from: del }); } catch (err) { reason = err.reason; }
    t("[合約] 非 owner 寫 VC 歷程被拒（bad_actor）", reason === "bad_actor", reason);
    p.destroy();
  }

  /* ---------- VC history on chain: the real event walk, then states on a fake chain ---------- */
  {
    const realEvents = await L.LEDGER.read(real.delegated.split(":")[3], RPC);
    t("[歷程] 從真實 Sepolia 讀回 DID 的事件（由舊到新，含 2 筆委派）",
      realEvents.filter((ev) => ev.type === "delegate").length >= 2 && realEvents.every((ev, i) => !i || ev.block >= realEvents[i - 1].block),
      JSON.stringify(realEvents.map((ev) => [ev.type, ev.block])));
    t("[歷程] 委派事件顯示為「授權簽名金鑰」", L.describeLedgerEvent(realEvents.find((ev) => ev.type === "delegate"), null).label.startsWith("授權簽名金鑰"));

    const vcL = { ...L.buildVc(form, owner.did, issuer.did), credentialStatus: L.ledgerStatusEntry(owner.did) };
    const signedL = { ...vcL, proof: await L.createProof(vcL, { ...delegate, did: owner.did, verificationMethod: owner.did + "#delegate-1" }) };
    t("[歷程] 結構檢查接受 credentialStatus", L.verifyVc(signedL).fails.length === 0, failsOf(L.verifyVc(signedL)));
    const key = L.vcStatusKey(signedL), digest = await L.vcDigest(signedL);
    let n = 0;
    const ev = (action, value = key) => ({ type: "attribute", name: L.LEDGER.names[action], value, block: 100 + ++n, time: 1790000000 + n, tx: "0x" + "ab".repeat(32), logIndex: 0 });
    const issued = () => ev("issued", e.concat([key, digest]));
    const realRead = L.LEDGER.read;
    const statusWith = async (events, vc = signedL) => { L.LEDGER.read = async () => events; return L.verifyStatus(vc, { rpcUrl: "stub://ledger" }); };

    let sr = await statusWith([]);
    t("[歷程] 鏈上沒有紀錄 → 只提醒，不失敗", sr.fails.length === 0 && sr.warns.some((w) => w.includes("沒有這張 VC 的簽發紀錄")), failsOf(sr));
    sr = await statusWith([issued()]);
    t("[歷程] 已登記簽發、雜湊相符 → 通過", sr.fails.length === 0 && sr.passes.some((p) => p.includes("雜湊相符")), failsOf(sr));
    sr = await statusWith([ev("issued", e.concat([key, e.id("other")]))]);
    t("[歷程] 鏈上雜湊和這份 VC 不同 → 失敗", sr.fails.some((f) => f.includes("雜湊與這份 VC 不同")), failsOf(sr));
    sr = await statusWith([issued(), ev("suspended")]);
    t("[歷程] 暫停 → 失敗", sr.fails.some((f) => f.includes("暫停中")), failsOf(sr));
    sr = await statusWith([issued(), ev("suspended"), ev("reinstated")]);
    t("[歷程] 暫停後恢復 → 通過", sr.fails.length === 0 && sr.passes.some((p) => p.includes("已恢復")), failsOf(sr));
    sr = await statusWith([issued(), ev("revoked"), ev("reinstated")]);
    t("[歷程] 撤銷是終局：之後的恢復不算數", sr.fails.some((f) => f.includes("已被發證者撤銷")), failsOf(sr));
    sr = await statusWith([issued(), ev("revoked", e.id("urn:uuid:another"))]);
    t("[歷程] 別張 VC 的撤銷不影響這張", sr.fails.length === 0, failsOf(sr));
    sr = await statusWith([issued()], { ...signedL, credentialStatus: { ...signedL.credentialStatus, registry: "0x" + "11".repeat(20) } });
    t("[歷程] credentialStatus 指向別的合約 → 失敗", sr.fails.some((f) => f.includes("別的合約")), failsOf(sr));
    const tamperedL = { ...signedL, credentialStatus: { ...signedL.credentialStatus, chainId: 1 } };
    L.ETHR.importResolver = stubResolver(docWith(true));
    fr = await L.verifyProof(tamperedL, { rpcUrl: "stub://ledger-tamper" });
    L.ETHR.importResolver = realImport;
    t("[歷程] credentialStatus 在簽名範圍內：簽完再改 → 簽名失敗", fr.fails.some((f) => f.includes("簽名驗證失敗")), failsOf(fr));
    L.LEDGER.read = async () => { throw new Error("RPC down"); };
    sr = await L.verifyStatus(signedL, {});
    t("[歷程] 讀不到鏈 → 提醒，不失敗", sr.fails.length === 0 && sr.warns.some((w) => w.includes("讀不到鏈上歷程")), failsOf(sr));
    L.LEDGER.read = realRead;
    sr = await L.verifyStatus(L.buildVc(form, owner.did, issuer.did));
    t("[歷程] 沒有 credentialStatus → 只說明無法撤銷", sr.fails.length === 0 && sr.warns.length === 0 && sr.infos.some((i) => i.includes("無法撤銷")));
    sr = await L.verifyStatus({ ...signedL, credentialStatus: { type: "SomethingElse" } });
    t("[歷程] 不認得的狀態類型 → 提醒", sr.warns.some((w) => w.includes("不認得")));

    const st = (events) => L.vcLedgerState(events, key);
    t("[歷程] 未登記不能撤銷、暫停", !!L.ledgerRefusal(st([]), "revoked") && !!L.ledgerRefusal(st([]), "suspended") && !L.ledgerRefusal(st([]), "issued"));
    t("[歷程] 不能重複登記、重複暫停、沒暫停就恢復",
      !!L.ledgerRefusal(st([issued()]), "issued") && !!L.ledgerRefusal(st([issued(), ev("suspended")]), "suspended") && !!L.ledgerRefusal(st([issued()]), "reinstated"));
    t("[歷程] 撤銷後任何動作都被擋", ["suspended", "reinstated", "revoked"].every((a) => !!L.ledgerRefusal(st([issued(), ev("revoked")]), a)));

    // The transaction recordVcEvent would send (MetaMask is faked by replacing sendRegistryTx)
    let sent = null;
    const realSend = L.ctx.sendRegistryTx;
    L.ctx.sendRegistryTx = async (w, method, args) => { sent = { method, args }; return { hash: "0x1" }; };
    await L.recordVcEvent({ address: owner.address }, "issued", signedL);
    const okIssue = sent.method === "setAttribute" && sent.args[0] === owner.address && e.decodeBytes32String(sent.args[1]) === "dpp/vc/issued" && sent.args[2] === e.concat([key, digest]);
    await L.recordVcEvent({ address: owner.address }, "revoked", signedL);
    L.ctx.sendRegistryTx = realSend;
    t("[歷程] 交易內容：setAttribute(issuer, dpp/vc/issued, key‖digest)；撤銷只帶 key",
      okIssue && e.decodeBytes32String(sent.args[1]) === "dpp/vc/revoked" && sent.args[2] === key, JSON.stringify(sent));
  }

  /* ---------- EAS: the real contract on Sepolia (read-only / simulated), then VC states on an in-memory EAS ---------- */
  {
    const p = new e.JsonRpcProvider(RPC, L.ETHR.chainId, { staticNetwork: true });
    const eas = new e.Contract(L.EAS.address, L.EAS.abi, p);
    const reg = new e.Contract(L.EAS.schemaRegistry, L.EAS.registryAbi, p);
    try {
      t("[EAS] Sepolia 上的 EAS 合約指向我們用的 SchemaRegistry", (await eas.getSchemaRegistry()) === L.EAS.schemaRegistry);
      const head = await p.getBlockNumber();
      let real = null;
      for (let back = 50000; !real && back <= 400000; back *= 2) {
        const logs = await p.getLogs({ address: L.EAS.schemaRegistry, fromBlock: head - back, toBlock: head });
        for (const l of logs.reverse()) {
          const sc = await reg.getSchema(l.topics[1]);
          if (sc.resolver === e.ZeroAddress) { real = sc; break; }
        }
      }
      t("[EAS] schema UID 算法和鏈上註冊處一致（真實 schema）", !!real && L.easSchemaUidOf(real.schema, real.revocable) === real.uid, real?.schema);
      const me = e.Wallet.createRandom().address;
      const exists = (await reg.getSchema(L.easSchemaUid("vc"))).uid !== e.ZeroHash;
      let regOk = true, regErr = "";
      try { await reg.register.staticCall(L.EAS.schemas.vc.def, e.ZeroAddress, true, { from: me }); } catch (err) { regOk = false; regErr = err.shortMessage; }
      t(`[EAS] 模擬註冊 VC schema：${exists ? "已註冊過 → 回滾" : "尚未註冊 → 可以註冊"}`, regOk === !exists, regErr);
      if (real) {
        const req = { schema: real.uid, data: { recipient: e.ZeroAddress, expirationTime: 0, revocable: real.revocable, refUID: e.ZeroHash,
          data: L.easEncode("vc", [e.id("a"), e.id("b")]), value: 0 } };
        let uid = "", detail = "";
        try { uid = await eas.attest.staticCall(req, { from: me }); } catch (err) { detail = err.shortMessage; }
        t("[EAS] 模擬 attest（不送出）成功，回傳 attestation UID", /^0x[0-9a-f]{64}$/.test(uid) && uid !== e.ZeroHash, detail);
        let uids = [];
        detail = "";
        try { uids = await eas.multiAttest.staticCall([{ schema: real.uid, data: [req.data, req.data] }], { from: me }); } catch (err) { detail = err.shortMessage; }
        t("[EAS] 模擬 multiAttest（兩筆合成一筆交易）回傳兩個 UID", uids.length === 2 && uids[0] !== uids[1], detail);
      }
      const att = (await p.getLogs({ address: L.EAS.address, topics: [eas.interface.getEvent("Attested").topicHash], fromBlock: head - 3000, toBlock: head })).at(-1);
      if (att) {
        const ev = eas.interface.parseLog(att), rd = L.easReader(RPC);
        try {
          const a = await rd.attestation(ev.args.uid);
          const found = await rd.attested(ev.args.attester, ev.args.schema, att.blockNumber);
          t("[EAS] 讀回真實 attestation，並用 attester＋schema 找得到它的事件",
            a.attester === ev.args.attester && a.schema === ev.args.schema && a.time > 0 && found.some((x) => x.uid === ev.args.uid));
        } finally { rd.close(); }
      }
    } catch (err) {
      t("[EAS] 讀取 Sepolia", false, err.shortMessage || err.message);
    } finally {
      p.destroy();
    }

    const { createFakeEas } = require("./fake-eas.js");
    const fake = createFakeEas(e);
    const realReader = L.EAS.reader, realSendEas = L.ctx.sendEasTx;
    L.EAS.reader = () => fake.reader;
    L.ctx.sendEasTx = fake.send;
    const wallet = { address: owner.address };
    const signEas = async (vc) => ({ ...vc, proof: await L.createProof(vc, { ...delegate, did: owner.did, verificationMethod: owner.did + "#delegate-1" }) });
    const signedE = await signEas({ ...L.buildVc(form, owner.did, issuer.did), credentialStatus: L.easStatusEntry(owner.did, fake.startBlock) });
    const status = (vc = signedE) => L.verifyStatus(vc, { rpcUrl: "stub://eas" });
    const state = (vc = signedE) => L.easVcState(fake.reader, owner.address, vc, fake.startBlock);
    const rawAttest = (w, vc, digest) => fake.send(w, "attest", [{ schema: L.easSchemaUid("vc"), data: { recipient: e.ZeroAddress,
      expirationTime: 0, revocable: true, refUID: e.ZeroHash, data: L.easEncode("vc", [L.vcStatusKey(vc), digest]), value: 0 } }]);
    // What the page does: read the state, refuse pointless actions, register a missing schema, then send
    const act = async (action, vc = signedE) => {
      const st = await state(vc);
      const refusal = L.ledgerRefusal(st, action);
      if (refusal) return refusal;
      if (action === "issued") await L.easEnsureSchema(wallet, "vc", fake.reader);
      if (action === "suspended") await L.easEnsureSchema(wallet, "suspension", fake.reader);
      await L.easRecordVcEvent(wallet, action, vc, st);
      return null;
    };

    t("[EAS] 結構檢查接受 EasVcStatus2026", L.verifyVc(signedE).fails.length === 0, failsOf(L.verifyVc(signedE)));
    let sr = await status();
    t("[EAS] 還沒有 attestation → 只提醒", sr.fails.length === 0 && sr.warns.some((w) => w.includes("沒有這張 VC 的簽發紀錄")), failsOf(sr));
    // Someone else attests this VC's id under the same schema: not the issuer, so it must not count
    const mallory = { address: e.Wallet.createRandom().address };
    await L.easEnsureSchema(mallory, "vc", fake.reader);
    await rawAttest(mallory, signedE, await L.vcDigest(signedE));
    sr = await status();
    t("[EAS] 別人替這張 VC 做的 attestation 不算數", sr.warns.some((w) => w.includes("沒有這張 VC 的簽發紀錄")), failsOf(sr));
    t("[EAS] schema 已存在時不再註冊", (await L.easEnsureSchema(wallet, "vc", fake.reader)) === null);

    t("[EAS] 登記簽發", (await act("issued")) === null);
    sr = await status();
    t("[EAS] 已登記、雜湊相符 → 通過", sr.fails.length === 0 && sr.passes.some((x) => x.includes("雜湊相符")), failsOf(sr));
    const issuedUid = (await state()).issued.uid;
    t("[EAS] attestation 的 recipient 是持有人地址、attester 是 issuer",
      fake.atts.get(issuedUid).recipient === L.DID_METHODS["did:ethr:"].parse(issuer.did).address && fake.atts.get(issuedUid).attester === owner.address);
    t("[EAS] 不能重複登記", !!(await act("issued")));
    t("[EAS] 沒暫停就恢復被擋", !!(await act("reinstated")));
    t("[EAS] 暫停 = 另一筆 attestation，refUID 指向簽發",
      (await act("suspended")) === null && fake.atts.get((await state()).suspended.uid).refUID === issuedUid);
    sr = await status();
    t("[EAS] 暫停 → 失敗", sr.fails.some((f) => f.includes("暫停中")), failsOf(sr));
    t("[EAS] 恢復 = 撤銷那筆暫停", (await act("reinstated")) === null);
    sr = await status();
    t("[EAS] 恢復後 → 通過，並說明曾被暫停", sr.fails.length === 0 && sr.passes.some((x) => x.includes("已恢復")), failsOf(sr));
    t("[EAS] 撤銷", (await act("revoked")) === null);
    sr = await status();
    t("[EAS] 撤銷 → 失敗", sr.fails.some((f) => f.includes("已被發證者撤銷")), failsOf(sr));
    const after = [];
    for (const a of ["issued", "suspended", "reinstated", "revoked"]) after.push(await act(a));
    t("[EAS] 撤銷後任何動作都被擋", after.every(Boolean), JSON.stringify(after));
    let again = "";
    try { await fake.send(wallet, "revoke", [{ schema: L.easSchemaUid("vc"), data: { uid: issuedUid, value: 0 } }]); } catch (err) { again = err.message; }
    t("[EAS] 合約本身也不允許再撤銷一次", again === "AlreadyRevoked");
    const hist = (await state()).history.map((h) => h.action).join(",");
    t("[EAS] 歷程依時間：簽發、暫停、恢復、撤銷", hist === "issued,suspended,reinstated,revoked", hist);

    const vcE2 = await signEas({ ...L.buildVc(form, owner.did, issuer.did), credentialStatus: L.easStatusEntry(owner.did, fake.startBlock) });
    await rawAttest(wallet, vcE2, e.id("other content"));
    sr = await status(vcE2);
    t("[EAS] 鏈上雜湊和這份 VC 不同 → 失敗；別張 VC 的撤銷不影響它", sr.fails.length === 1 && sr.fails[0].includes("雜湊與這份 VC 不同"), failsOf(sr));
    sr = await status({ ...vcE2, credentialStatus: { ...vcE2.credentialStatus, schema: e.id("another schema") } });
    t("[EAS] credentialStatus 指向別的 schema → 失敗", sr.fails.some((f) => f.includes("別的合約、鏈或 schema")), failsOf(sr));
    L.EAS.reader = () => { throw new Error("RPC down"); };
    sr = await status();
    t("[EAS] 讀不到鏈 → 提醒，不失敗", sr.fails.length === 0 && sr.warns.some((w) => w.includes("讀不到 EAS 紀錄")), failsOf(sr));
    L.EAS.reader = realReader;
    L.ctx.sendEasTx = realSendEas;
  }

  /* ---------- did:key resolution ---------- */
  const kd = (await keyM.generate()).did;
  const kres = await keyM.resolve(kd);
  t("[解析] did:key 文件由字串推導，含 Multikey 公鑰", kres.didDocument.verificationMethod[0].publicKeyMultibase === kd.slice(8));

  /* ---------- did:web (hosting simulated with a fake fetch) ---------- */
  const webM = L.DID_METHODS["did:web:"];
  const hosted = new Map(); // URL → DID document, i.e. what the fake web server serves
  L.WEB.fetch = async (url) => hosted.has(url)
    ? { status: 200, statusText: "OK", json: async () => clone(hosted.get(url)) }
    : { status: 404, statusText: "Not Found", json: async () => { throw new Error("not JSON"); } };

  t("[web] did:web:example.com → /.well-known/did.json", webM.parse("did:web:example.com").url === "https://example.com/.well-known/did.json");
  t("[web] 有路徑 → /issuers/acme/did.json", webM.parse("did:web:example.com:issuers:acme").url === "https://example.com/issuers/acme/did.json");
  t("[web] port 寫成 %3A", webM.parse("did:web:localhost%3A8443").url === "https://localhost:8443/.well-known/did.json");
  t("[web] 網域輸入轉 DID（含 https://、port、路徑）",
    L.didWebFromDomain("https://Example.com/issuers/acme/") === "did:web:example.com:issuers:acme" &&
    L.didWebFromDomain("localhost:8443") === "did:web:localhost%3A8443");
  t("[web] 格式錯誤被拒", throws(() => webM.parse("did:web:")) && throws(() => webM.parse("did:web:exa mple.com")) &&
    throws(() => webM.parse("did:web:a.com::b")));

  const webIssuer = await webM.generate({ domain: "issuer.example" });
  const webDid = webIssuer.did, webUrl = webM.parse(webDid).url;
  const webVc = L.buildVc(form, webDid, (await keyM.generate()).did);
  const webSigned = { ...webVc, proof: await L.createProof(webVc, webIssuer) };
  t("[web] proof 用 #key-1 與 eddsa-jcs-2022",
    webSigned.proof.verificationMethod === webDid + "#key-1" && webSigned.proof.cryptosuite === "eddsa-jcs-2022");
  t("[web] VC 結構檢查無錯誤", L.verifyVc(webSigned).fails.length === 0, failsOf(L.verifyVc(webSigned)));

  hosted.set(webUrl, webIssuer.didDocument);
  let wr = await L.verifyProof(webSigned);
  t("[web] did.json 已上線 → 通過且沒有提醒", wr.fails.length === 0 && wr.warns.length === 0 && wr.passes.some((p) => p.startsWith("已從")),
    failsOf(wr) + " / " + wr.warns.join(" | "));
  const webTampered = clone(webSigned);
  webTampered.credentialSubject.scope += "!";
  t("[web] 竄改 claim → 失敗", (await L.verifyProof(webTampered)).fails.length > 0);

  hosted.delete(webUrl);
  wr = await L.verifyProof(webSigned);
  t("[web] 尚未上線 → 用本頁暫存的文件模擬並提醒", wr.fails.length === 0 && wr.warns.some((w) => w.includes("尚未放上")), failsOf(wr));
  L.WEB.localDocs.delete(webDid);
  wr = await L.verifyProof(webSigned);
  t("[web] 沒上線、也不是本頁產生的 → 失敗", wr.fails.some((f) => f.includes("無法從")), failsOf(wr));

  const rotated = clone(webIssuer.didDocument);
  rotated.verificationMethod[0].publicKeyMultibase =
    (await webM.generate({ domain: "other.example" })).didDocument.verificationMethod[0].publicKeyMultibase;
  hosted.set(webUrl, rotated);
  t("[web] 網站上換了金鑰 → 舊簽名失敗", (await L.verifyProof(webSigned)).fails.some((f) => f.includes("簽名驗證失敗")));
  const noAssertion = clone(webIssuer.didDocument);
  noAssertion.assertionMethod = [];
  hosted.set(webUrl, noAssertion);
  t("[web] 金鑰不在 assertionMethod → 失敗", (await L.verifyProof(webSigned)).fails.some((f) => f.includes("assertionMethod")));
  const wrongId = clone(webIssuer.didDocument);
  wrongId.id = "did:web:evil.example";
  hosted.set(webUrl, wrongId);
  t("[web] did.json 的 id 與 DID 不符 → 失敗", (await L.verifyProof(webSigned)).fails.some((f) => f.includes("does not match")));

  // JsonWebKey2020 + publicKeyJwk with a relative id, the shape most published did:web documents use
  const jwkPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const { kty, crv, x } = await crypto.subtle.exportKey("jwk", jwkPair.publicKey);
  const jwkDid = "did:web:jwk.example";
  hosted.set(webM.parse(jwkDid).url, { id: jwkDid, assertionMethod: ["#k1"],
    verificationMethod: [{ id: "#k1", type: "JsonWebKey2020", controller: jwkDid, publicKeyJwk: { kty, crv, x } }] });
  const jwkVc = L.buildVc(form, jwkDid, (await keyM.generate()).did);
  const jwkSigned = { ...jwkVc, proof: await L.createProof(jwkVc,
    { did: jwkDid, cryptosuite: "eddsa-jcs-2022", privateKey: jwkPair.privateKey, verificationMethod: jwkDid + "#k1" }) };
  wr = await L.verifyProof(jwkSigned);
  t("[web] JsonWebKey2020（publicKeyJwk、相對 id #k1）也能驗", wr.fails.length === 0, failsOf(wr));

  // Key file round trip: a reloaded page must still sign for the published did.json
  const keyIssuer = await webM.generate({ domain: "keys.example" });
  const keyFile = JSON.parse(JSON.stringify(await webM.exportKeyFile(keyIssuer)));
  t("[web] 私鑰檔含 did、verificationMethod、Ed25519 JWK 私鑰",
    keyFile.did === keyIssuer.did && keyFile.privateKeyJwk.crv === "Ed25519" && !!keyFile.privateKeyJwk.d);
  L.WEB.localDocs.clear();
  const reloaded = await webM.importKeyFile(keyFile);
  t("[web] 匯入後重建出同一份 did.json", JSON.stringify(reloaded.didDocument) === JSON.stringify(keyIssuer.didDocument));
  hosted.set(webM.parse(keyIssuer.did).url, keyIssuer.didDocument);
  const keyVc = L.buildVc(form, keyIssuer.did, (await keyM.generate()).did);
  wr = await L.verifyProof({ ...keyVc, proof: await L.createProof(keyVc, reloaded) });
  t("[web] 匯入的私鑰簽的 VC 能用網站上的 did.json 驗過", wr.fails.length === 0 && wr.warns.length === 0, failsOf(wr));
  t("[web] 壞掉的私鑰檔被拒", await webM.importKeyFile({ did: keyIssuer.did }).then(() => false, () => true));
  t("[web] 網站狀態：same / different / unpublished",
    await webM.publishedStatus(reloaded) === "same" &&
    await webM.publishedStatus(await webM.generate({ domain: "keys.example" })) === "different" &&
    await webM.publishedStatus(await webM.generate({ domain: "nothing-here.example" })) === "unpublished");

  /* ---------- On-chain status for a did:web issuer: the account must be published in its did.json ---------- */
  {
    const acct = L.ethers.Wallet.createRandom().address;
    const vcW = { ...L.buildVc(form, webDid, (await keyM.generate()).did) };
    vcW.credentialStatus = L.ledgerStatusEntry(webDid, acct);
    hosted.set(webUrl, webIssuer.didDocument);
    let r = L.report();
    t("[鏈上帳戶] did.json 沒公布這個帳戶 → ✗", (await L.ledgerAccount(r, vcW, vcW.credentialStatus)) === null && r.fails.some((f) => f.includes("沒有公布")), failsOf(r));
    hosted.set(webUrl, { ...webIssuer.didDocument, service: [L.ledgerAccountService(webDid, [acct])] });
    r = L.report();
    t("[鏈上帳戶] 公布在 DppLedgerAccount（CAIP-10）→ 採信這個帳戶", (await L.ledgerAccount(r, vcW, vcW.credentialStatus)) === acct && r.fails.length === 0, failsOf(r));
    r = L.report();
    t("[鏈上帳戶] 非 did:ethr 發證者沒寫 account → ✗", (await L.ledgerAccount(r, vcW, L.ledgerStatusEntry(webDid))) === null && r.fails.length === 1);
    const eth = await ethrM.generate();
    r = L.report();
    t("[鏈上帳戶] did:ethr 發證者：account 必須是自己的地址", (await L.ledgerAccount(r, { issuer: eth.did }, { account: acct })) === null &&
      (await L.ledgerAccount(L.report(), { issuer: eth.did }, {})) === ethrM.parse(eth.did).address);
    t("[鏈上帳戶] 綁定同意書寫明 DID、帳戶與鏈", L.ledgerBindMessage(webDid, acct).includes(webDid) && L.ledgerBindMessage(webDid, acct).includes(acct) && L.ledgerBindMessage(webDid, acct).includes("11155111"));
    t("[鏈上帳戶] VcEngine.statusFor：did:web + account → EAS／ERC-1056 項目帶 account",
      (await L.VcEngine.statusFor({ did: webDid }, { ledger: "eas", account: acct, blockNumber: async () => 5 })).account === acct &&
      (await L.VcEngine.statusFor({ did: webDid }, { ledger: "erc1056", account: acct })).type === "EthrVcLedgerStatus2026" &&
      Array.isArray(await L.VcEngine.statusFor({ did: webDid }, { ledger: "list" })));
    hosted.set(webUrl, webIssuer.didDocument);
  }

  /* ---------- W3C Bitstring Status List (did:web issuers; hosting simulated with the same fake fetch) ---------- */
  {
    const W3C_EMPTY = "uH4sIAAAAAAAAA-3BMQEAAADCoPVPbQwfoAAAAAAAAAAAAAAAAAAAAIC3AYbSVKsAQAAA"; // spec example: 131072 zero bits
    const empty = await L.statusDecode(W3C_EMPTY);
    t("[狀態清單] 解得開 W3C 規範範例（16 KB、全為 0）", empty.length === 16384 && empty.every((b) => b === 0));
    const enc = await L.statusEncode([0, 7, 131071]);
    const dec = await L.statusDecode(enc);
    t("[狀態清單] 編碼：u + base64url(gzip)，第 0 位是第一個位元組的最左邊",
      enc.startsWith("uH4sI") && dec.length === 16384 && dec[0] === 0x81 && dec[16383] === 0x01 &&
      L.statusBit(dec, 7) && !L.statusBit(dec, 8) && L.statusIndices(dec).join() === "0,7,131071");
    t("[狀態清單] 清單網址放在 did.json 旁邊",
      L.statusListUrl("did:web:issuer.example", "revocation") === "https://issuer.example/status/revocation.json" &&
      L.statusListUrl("did:web:example.com:issuers:acme", "suspension") === "https://example.com/issuers/acme/status/suspension.json");

    L.STATUS.fetch = L.WEB.fetch;
    L.STATUS.local.clear();
    const sIssuer = await webM.generate({ domain: "status.example" });
    hosted.set(webM.parse(sIssuer.did).url, sIssuer.didDocument);
    const sign = async (vc, keys = sIssuer) => ({ ...vc, proof: await L.createProof(vc, keys) });
    const vcS = await sign({ ...L.buildVc(form, sIssuer.did, "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"), credentialStatus: L.statusEntries(sIssuer.did, 42) });
    const other = await sign({ ...L.buildVc(form, sIssuer.did, "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"), credentialStatus: L.statusEntries(sIssuer.did, 43) });
    const [revUrl, susUrl] = vcS.credentialStatus.map((e) => e.statusListCredential);
    const st = (vc = vcS) => L.verifyStatus(vc, {});
    const publish = () => { for (const [url, list] of L.STATUS.local) hosted.set(url, clone(list)); };

    t("[狀態清單] VC 帶兩個 BitstringStatusListEntry（撤銷、暫停，同一個 index）",
      vcS.credentialStatus.length === 2 && vcS.credentialStatus.every((e) => e.type === "BitstringStatusListEntry" && e.statusListIndex === "42") &&
      L.verifyVc(vcS).fails.length === 0);
    let sr = await st();
    t("[狀態清單] 清單還沒放上網站 → 提醒，不失敗", sr.fails.length === 0 && sr.warns.filter((w) => w.includes("取不到")).length === 2, failsOf(sr));

    // The issuer publishes two empty lists first (what the page does on the first revoke is the same signing step)
    for (const purpose of ["revocation", "suspension"]) {
      const unsigned = L.buildStatusListVc(sIssuer.did, purpose, await L.statusEncode([]));
      hosted.set(unsigned.id, await sign(unsigned));
    }
    sr = await st();
    t("[狀態清單] 已發布、位元為 0 → 通過（清單簽章、發證者、用途都檢查）",
      sr.fails.length === 0 && sr.warns.length === 0 && sr.passes.some((p) => p.includes("撤銷清單：未撤銷")) && sr.passes.some((p) => p.includes("清單本身的簽章正確")), failsOf(sr) + sr.warns.join());

    await L.updateStatus(sIssuer, vcS, "suspension", true);
    sr = await st();
    t("[狀態清單] 暫停後、還沒發布 → 用本頁暫存的清單判暫停，並提醒其他人看不到",
      sr.fails.some((f) => f.includes("暫停中")) && sr.warns.some((w) => w.includes("本頁暫存")), failsOf(sr));
    publish();
    sr = await st();
    t("[狀態清單] 發布後 → 暫停中（不再提醒），本頁暫存自動清掉",
      sr.fails.some((f) => f.includes("暫停中")) && !sr.warns.length && !L.STATUS.local.has(susUrl), failsOf(sr) + sr.warns.join());
    sr = await st(other);
    t("[狀態清單] 同一份清單上的另一張 VC 不受影響", sr.fails.length === 0, failsOf(sr));
    await L.updateStatus(sIssuer, vcS, "suspension", false);
    publish();
    sr = await st();
    t("[狀態清單] 恢復 → 通過", sr.fails.length === 0, failsOf(sr));
    const refuse = async (...a) => L.updateStatus(...a).then(() => "", (e) => e.message);
    t("[狀態清單] 沒暫停就恢復被擋", (await refuse(sIssuer, vcS, "suspension", false)).includes("沒有暫停"));

    await L.updateStatus(sIssuer, vcS, "revocation", true);
    publish();
    sr = await st();
    t("[狀態清單] 撤銷 → 失敗", sr.fails.some((f) => f.includes("已被發證者撤銷")), failsOf(sr));
    t("[狀態清單] 撤銷不可逆、不能重複撤銷",
      (await refuse(sIssuer, vcS, "revocation", false)).includes("無法復原") && (await refuse(sIssuer, vcS, "revocation", true)).includes("已經是撤銷"));
    const stranger = await webM.generate({ domain: "stranger.example" });
    t("[狀態清單] 不是發證者的金鑰不能改狀態", (await refuse(stranger, other, "revocation", true)).includes("只有這張 VC 的發證者"));

    const good = hosted.get(revUrl);
    const flipped = clone(good);
    flipped.credentialSubject.encodedList = await L.statusEncode([]);
    hosted.set(revUrl, flipped);
    sr = await st();
    t("[狀態清單] 清單被改（偷偷清掉位元、沒重簽）→ 清單簽章失敗", sr.fails.some((f) => f.includes("清單本身的簽章無效")), failsOf(sr));
    hosted.set(revUrl, await sign({ ...L.buildStatusListVc(stranger.did, "revocation", await L.statusEncode([])), id: revUrl }, stranger));
    hosted.set(webM.parse(stranger.did).url, stranger.didDocument);
    sr = await st();
    t("[狀態清單] 別人簽的清單 → 失敗", sr.fails.some((f) => f.includes("不是這張 VC 的發證者")), failsOf(sr));
    hosted.set(revUrl, hosted.get(susUrl));
    sr = await st();
    t("[狀態清單] 用途不符（拿暫停清單當撤銷清單）→ 失敗", sr.fails.some((f) => f.includes("statusPurpose")), failsOf(sr));
    hosted.set(revUrl, good);
    const far = await sign({ ...L.buildVc(form, sIssuer.did, "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"),
      credentialStatus: [{ ...L.statusEntries(sIssuer.did, 1)[0], statusListIndex: "200000" }] });
    sr = await st(far);
    t("[狀態清單] index 超出清單長度 → 失敗", sr.fails.some((f) => f.includes("超出")), failsOf(sr));
    const tamperedVc = clone(vcS);
    tamperedVc.credentialStatus[0].statusListIndex = "43";
    t("[狀態清單] credentialStatus 在簽名範圍內：改 index 躲撤銷 → 簽名失敗", (await L.verifyProof(tamperedVc)).fails.length > 0);
    L.STATUS.fetch = async () => { throw new Error("offline"); };
    sr = await st(other);
    t("[狀態清單] 取不到清單 → 提醒，不失敗", sr.fails.length === 0 && sr.warns.some((w) => w.includes("取不到")), failsOf(sr));
    L.STATUS.fetch = null;
    L.STATUS.local.clear();
  }

  L.WEB.fetch = null; // real network from here on
  const dif = await webM.resolve("did:web:identity.foundation");
  t("[web] 真實 did:web 解析（identity.foundation）", dif.didDocument?.id === "did:web:identity.foundation",
    JSON.stringify(dif.didResolutionMetadata));

  /* ---------- VC engine: the one entry point the pages use ---------- */
  {
    const V = L.VcEngine;
    const iss = await V.generate("did:key:"), hold = await V.generate("did:key:");
    const generic = V.credential({ type: "ExampleCredential", issuer: iss.did, subject: { id: "https://example.com/thing/1", name: "x" }, validUntil: "2030-01-01" });
    t("[VC 引擎] credential()：通用 VC 2.0（日期補成時間、沒有 ISO 期待）",
      generic["@context"][0] === "https://www.w3.org/ns/credentials/v2" && generic.type.join() === "VerifiableCredential,ExampleCredential" &&
      generic.validUntil === "2030-01-01T00:00:00Z" && /^urn:uuid:/.test(generic.id));
    const signedG = await V.sign(generic, iss);
    let vr = await V.verify(signedG);
    t("[VC 引擎] verify()：非 ISO 的 VC 用 generic profile → valid（subject id 可以是網址）", vr.verdict === "valid", failsOf(vr) + vr.warns.join());
    vr = await V.verify({ ...signedG, credentialSubject: { ...signedG.credentialSubject, name: "y" } });
    t("[VC 引擎] verify()：竄改 → invalid，訊息帶 [簽名]", vr.verdict === "invalid" && vr.fails.some((f) => f.startsWith("[簽名]")));
    const iso = await V.sign(V.isoCertificate(form, iss.did, hold.did), iss);
    vr = await V.verify(iso);
    t("[VC 引擎] verify()：ISO 證書自動用 iso profile、沒有狀態欄位 → ℹ", vr.verdict === "valid" && vr.infos.some((i) => i.includes("[狀態]")), failsOf(vr) + vr.warns.join());
    t("[VC 引擎] verify(profile: iso)：非 ISO 的 VC 會被提醒（主頁的預期）", (await V.verify(signedG, { profile: "iso" })).verdict === "warning");
    const refuse = async (f) => f().then(() => "", (e) => e.message);
    t("[VC 引擎] sign()：issuer 不是這把私鑰 → 拒簽；已有 proof → 拒簽",
      (await refuse(() => V.sign(generic, hold))).includes("私鑰 = 簽發能力") && (await refuse(() => V.sign(signedG, iss))).includes("已經有 proof"));
    const vp = await V.present([iso], hold);
    const vpr = await V.verifyPresentation(vp);
    t("[VC 引擎] present() / verifyPresentation()：holder 簽 VP（authentication）", vp.proof.proofPurpose === "authentication" && !vpr.fails.length, failsOf(vpr));
    t("[VC 引擎] statusFor()：did:key 沒有、did:web 兩個 Bitstring、MetaMask 走鏈上",
      (await V.statusFor(iss)) === undefined &&
      (await V.statusFor({ did: "did:web:issuer.example" })).map((e) => e.statusPurpose).join() === "revocation,suspension" &&
      (await V.statusFor({ did: owner.did, viaWallet: true })).type === "EthrVcLedgerStatus2026" &&
      (await V.statusFor({ did: owner.did, viaWallet: true }, { ledger: "eas", blockNumber: async () => 123 })).fromBlock === 123);
    t("[VC 引擎] status.kind()", V.status.kind({ credentialStatus: L.statusEntries("did:web:a.example") }) === "bitstring" &&
      V.status.kind({ credentialStatus: L.ledgerStatusEntry(owner.did) }) === "erc1056" && V.status.kind(iso) === null);
    t("[VC 引擎] status.change()：沒有狀態清單的 VC 被拒；status.record()：不是發證帳戶被拒",
      (await refuse(() => V.status.change(iso, iss, "revoke"))).includes("沒有狀態清單") &&
      (await refuse(() => V.status.record({ issuer: owner.did, credentialStatus: L.ledgerStatusEntry(owner.did) }, { did: "did:ethr:sepolia:0x0" }, "issued"))).includes("只有紀錄帳戶"));
    const link = await V.digestSRI(iso);
    t("[VC 引擎] digestSRI()：sha256- + base64（JCS 後的 SHA-256）", link.id === iso.id && /^sha256-[A-Za-z0-9+/]{43}=$/.test(link.digestSRI));
  }

  /* ---------- VC engine, split as in the reference architecture: four engines + events ---------- */
  {
    const V = L.VcEngine;
    t("[VC 引擎] 四個子引擎（發行、驗證、吊銷與狀態、代管金鑰與身分）＋事件通知",
      ["issuance", "verification", "status", "keys", "events"].every((k) => typeof V[k] === "object") &&
      typeof V.issuance.sign === "function" && typeof V.verification.verifier === "function" && typeof V.keys.custodial.rotate === "function");
    const seen = [];
    const off = V.events.on((e) => seen.push(e.type));
    const did = "did:web:custody.example";
    const ring = [];
    ring.push(await V.keys.custodial.create(did, ring));
    t("[代管金鑰] 建立：#key-1、active、sealed 私鑰（HSM 的替身）", ring[0].id === did + "#key-1" && ring[0].state === "active" && !!ring[0].sealed.d);
    const handle = await V.keys.custodial.unseal(ring[0]);
    let exportable = true;
    try { await crypto.subtle.exportKey("jwk", handle); } catch { exportable = false; }
    t("[代管金鑰] 解封後的金鑰只能簽、不能匯出", handle.extractable === false && !exportable);
    hosted.set(webM.parse(did).url, V.keys.custodial.didDocument(did, ring));
    const vc1 = await V.sign(V.credential({ type: "ExampleCredential", issuer: did, subject: { id: "https://example.com/1" } }), V.keys.custodial.signer(did, ring[0], handle));
    L.WEB.fetch = async (url) => hosted.has(url) ? { status: 200, statusText: "OK", json: async () => clone(hosted.get(url)) } : { status: 404, statusText: "Not Found", json: async () => { throw new Error("x"); } };
    t("[代管金鑰] 用代管金鑰簽的 VC，對著 did.json 驗證通過", (await V.verify(vc1)).verdict === "valid");
    const { old, key } = await V.keys.custodial.rotate(did, ring);
    ring.push(key);
    hosted.set(webM.parse(did).url, V.keys.custodial.didDocument(did, ring));
    t("[代管金鑰] 輪替：舊金鑰 retired 但留在 did.json，舊 VC 仍有效", old.state === "retired" && key.id === did + "#key-2" &&
      (await V.verify(vc1)).verdict === "valid");
    t("[代管金鑰] 撤銷：從 did.json 移除、丟掉 sealed，舊 VC 失效", V.keys.custodial.revoke(ring[0]) === false && !ring[0].sealed &&
      (hosted.set(webM.parse(did).url, V.keys.custodial.didDocument(did, ring)), (await V.verify(vc1)).verdict === "invalid"));
    t("[事件通知] 引擎發出 key.* / credential.issued / credential.verified 事件",
      ["key.created", "key.rotated", "key.revoked", "credential.issued", "credential.verified"].every((x) => seen.includes(x)), seen.join());
    off();
    const before = seen.length;
    V.events.emit("test.event", {});
    t("[事件通知] 取消訂閱後不再收到", seen.length === before);
    V.events.on(() => { throw new Error("bad subscriber"); });
    let ok = true;
    try { await V.verify(vc1); } catch { ok = false; }
    V.events.listeners.clear();
    t("[事件通知] 訂閱者出錯不影響引擎", ok);
    const verifier = V.verification.verifier("did:web:shop.example");
    t("[VC 引擎] verification.verifier() 發出綁定受眾的 challenge", verifier.createRequest().domain === "did:web:shop.example");
    L.WEB.fetch = null;
  }

  /* ---------- DPP engine: ERP data → passport VCs → role-based resolver ---------- */
  {
    const D = L.DppEngine, V = L.VcEngine;
    t("[DPP 引擎] GS1：檢查碼、13 碼補 14 碼、錯誤檢查碼被擋",
      D.gs1.checkDigit("0400638133393") === "1" && D.gs1.gtin14("4006381333931") === "04006381333931" &&
      throws(() => D.gs1.gtin14("4006381333932")));
    const path = D.gs1.path({ gtin: "4712345000015", batch: "B 7", serial: "SN/1" });
    t("[DPP 引擎] GS1 Digital Link：組路徑、解析（含網址形式），格式錯誤被擋",
      path === "/01/04712345000015/10/B%207/21/SN%2F1" && D.gs1.parse("https://id.example.com" + path).serial === "SN/1" &&
      D.gs1.parse(path).batch === "B 7" && throws(() => D.gs1.parse("/02/123")));

    const sap = D.fromErp({ adapter: "sap", input: D.samples.sap });
    t("[DPP 引擎] SAP 轉接器＋預設對應表 → 產品識別與 9 個護照欄位，無缺漏",
      sap.product.gtin === "04712345000015" && sap.product.serial === "SN-0001" && sap.product.category === "電子產品" &&
      sap.attributes.length === 9 && sap.attributes.every((a) => a.value) && sap.missing.length === 0 && sap.unmapped.join() === "MATNR,ERDAT", JSON.stringify(sap.unmapped));
    const csv = D.fromErp({ adapter: "csv", input: D.samples.csv });
    t("[DPP 引擎] CSV 轉接器 → 電池類別", csv.product.category === "電池" && csv.attributes.find((a) => a.key === "capacity").value === "10000" && !csv.missing.length);
    const partial = D.fromErp({ adapter: "json", input: { gtin: "4712345000039", serial: "TX-1", name: "T 恤", category: "紡織品", fibre: "棉 100%", Custom_CO2: "5" },
      mapping: { Custom_CO2: "carbon" } });
    t("[DPP 引擎] 自訂對應表生效；缺必填欄位會列出", partial.attributes.find((a) => a.key === "carbon").value === "5" &&
      partial.missing.join() === "高度關注物質（SVHC）,紡紗、織造與裁縫地", partial.missing.join());
    t("[DPP 引擎] 沒有公開欄位 → 不能發布", !D.validate("紡織品", D.template("紡織品").map((a) => ({ ...a, value: a.tier === "public" ? "" : a.value }))).ok);
    t("[DPP 引擎] 不支援的類別被擋", throws(() => D.fieldsOf("汽車")));

    const maker = await V.generate("did:key:"), cb = await V.generate("did:key:");
    const cert = await V.sign(V.isoCertificate(form, cb.did, maker.did), cb);
    const bundle = await D.buildPassport({ product: { ...sap.product, manufacturer: { id: maker.did, name: "範例科技" } }, attributes: sap.attributes,
      issuer: maker.did, certificates: [cert], resolverHost: "id.example.com" });
    const signed = await D.signPassport(bundle, (doc) => V.sign(doc, maker), (opts) => V.sdJwt.issue(opts, maker));
    const pub = signed.passport.credentialSubject;
    t("[DPP 引擎] 護照：GS1 網址當 subject id、公開欄位不含受限資料、引用證書帶 digestSRI",
      signed.upi === "https://id.example.com/01/04712345000015/21/SN-0001" && pub.id === signed.upi &&
      pub.attributes.length === 5 && !pub.attributes.some((a) => a.key === "disassembly") && signed.passport.relatedResource[0].id === cert.id);
    const rc = await V.sdJwt.claims(signed.restricted);
    t("[DPP 引擎] 受限與機關欄位是一張 SD-JWT，每個欄位可單獨揭露，指回護照",
      rc.claims.passport === signed.passport.id && rc.claims.tiers.authority.conformity.label === "符合性聲明" &&
      rc.disclosable.map((d) => d.path).sort().join() === "tiers.authority.conformity,tiers.restricted.disassembly,tiers.restricted.hazard,tiers.restricted.spareParts");
    const rv = await V.sdJwt.verify(signed.restricted);
    t("[DPP 引擎] 受限 SD-JWT 驗證通過（發證者 = 護照的發證者）", rv.verdict === "valid" && rv.payload.iss === maker.did && rv.payload.sub === signed.upi, failsOf(rv));
    let pv = await D.verifyPassport(signed.passport, { certificates: { [cert.id]: cert } });
    t("[DPP 引擎] 驗證護照：簽章有效、引用證書摘要相符 → valid", pv.verdict === "valid" && pv.linked[0].ok, failsOf(pv) + pv.warns.join() + JSON.stringify(pv.linked));
    const swapped = { ...cert, credentialSubject: { ...cert.credentialSubject, scope: "所有產品" } };
    pv = await D.verifyPassport(signed.passport, { certificates: { [cert.id]: swapped } });
    t("[DPP 引擎] 引用的證書被換掉 → warning（摘要不同）", pv.verdict === "warning" && pv.linked[0].reason.includes("被換過"));
    pv = await D.verifyPassport(signed.passport);
    t("[DPP 引擎] 找不到引用的證書 → warning", pv.verdict === "warning" && pv.linked[0].reason.includes("找不到"));

    const pubHtml = await D.resolve(signed, { role: "public", accept: "text/html" });
    t("[DPP 引擎] Resolver：一般大眾 + text/html → HTML，只有公開欄位",
      pubHtml.contentType === "text/html" && pubHtml.body.includes("智慧電源供應器 PSU-650") && pubHtml.body.includes("產品碳足跡") &&
      !pubHtml.body.includes("T10 螺絲") && !pubHtml.body.includes("EU DoC"));
    const partner = await D.resolve(signed, { role: "partner", accept: "application/json" });
    const partnerRows = await D.disclosed(partner.body.restricted);
    const partnerV = await V.sdJwt.verify(partner.body.restricted);
    t("[DPP 引擎] Resolver：合作夥伴 + JSON → 護照 + 只揭露受限層級的 SD-JWT（機關欄位只剩摘要）",
      partner.contentType === "application/json" && Object.keys(partnerRows).join() === "restricted" && partnerRows.restricted.length === 3 &&
      partnerV.verdict === "valid" && partnerV.disclosed === 3 && partnerV.hidden === 1, failsOf(partnerV));
    const gov = await D.resolve(signed, { role: "government", accept: "application/json" });
    const pa = await L.sdJwtAnatomy(partner.body.restricted);
    t("[SD-JWT 結構圖] 合作夥伴收到的護照 SD-JWT：受限層 3 個摘要對上揭露，機關層 1 個摘要沒有揭露",
      pa.slots.filter((x) => x.path === "tiers.restricted" && x.disclosure).length === 3 &&
      pa.slots.filter((x) => x.path === "tiers.authority" && !x.disclosure).length === 1 &&
      pa.disclosures.every((d) => d.matched && d.path.startsWith("tiers.restricted.")) && pa.kb === null);
    t("[DPP 引擎] Resolver：主管機關 → 全部分級", Object.keys(await D.disclosed(gov.body.restricted)).join() === "restricted,authority");
    t("[DPP 引擎] Resolver：一般大眾 + JSON → 沒有受限 SD-JWT", (await D.resolve(signed, { role: "public", accept: "application/json" })).body.restricted === null);
    const partnerHtml = (await D.resolve(signed, { role: "partner", accept: "text/html" })).body;
    t("[DPP 引擎] Resolver：合作夥伴看 HTML 也看得到受限欄位（標示分級），看不到機關欄位",
      partnerHtml.includes("T10 螺絲") && partnerHtml.includes("受限") && !partnerHtml.includes("EU DoC"));
    t("[DPP 引擎] 內容協商：Accept 優先；沒寫 Accept 時瀏覽器給 HTML、程式給 JSON",
      D.negotiate("application/ld+json, text/html;q=0.5") === "application/json" && D.negotiate("", "Mozilla/5.0 Chrome") === "text/html" &&
      D.negotiate("*/*", "curl/8.0") === "application/json");
    const evil = await D.buildPassport({ product: { ...sap.product, name: "<script>alert(1)</script>" }, attributes: sap.attributes, issuer: maker.did });
    const evilHtml = (await D.resolve(evil, { accept: "text/html" })).body;
    t("[DPP 引擎] HTML 會跳脫特殊字元", !evilHtml.includes("<script>alert") && evilHtml.includes("&lt;script&gt;"));
    const repairVc = { type: ["VerifiableCredential", "AuthorizedRepairerCredential"] }, otherVc = { type: ["VerifiableCredential", "SomethingElse"] };
    t("[DPP 引擎] VP 裡的資格憑證決定角色（通過檢查才算）",
      (await D.roleFromPresentation({ verifiableCredential: [otherVc, repairVc] }, async () => true)) === "partner" &&
      (await D.roleFromPresentation({ verifiableCredential: [repairVc] }, async () => false)) === "public");
  }

  /* ---------- Product-passport QR link: VC packed into #vc=… ---------- */
  {
    const shareIssuer = await keyM.generate();
    const shareVc = L.buildVc(form, shareIssuer.did, (await keyM.generate()).did);
    const signedShare = { ...shareVc, proof: await L.createProof(shareVc, shareIssuer) };
    const packed = await L.packVc(signedShare);
    const back = await L.unpackVc(packed);
    t("[QR] 壓縮後只含網址安全字元", /^[A-Za-z0-9_-]+$/.test(packed));
    t("[QR] 解壓後與原 VC 完全相同", JSON.stringify(back) === JSON.stringify(signedShare));
    const sr = await L.verifyProof(back);
    t("[QR] 從連結還原的 VC 簽名照樣驗過", sr.fails.length === 0, failsOf(sr));
    // QR byte capacity at version 40: 2331 bytes with M error correction, 2953 with L
    const link = "https://chenyan1114.github.io/dpp/#vc=" + packed;
    t(`[QR] 連結長度 ${link.length} 字元，放得進 QR code（M 級上限 2331）`, link.length <= 2331);
    t("[QR] 壞掉的連結被拒", await L.unpackVc("not-a-valid-packed-vc").then(() => false, () => true));
  }

  /* ---------- VP phase 1: static VP, holder signature and holder binding ---------- */
  {
    const issuer = await keyM.generate(), holder = await keyM.generate(), stranger = await keyM.generate();
    const issueTo = async (subject, number) => {
      const v = L.buildVc({ ...form, number }, issuer.did, subject.did);
      return { ...v, proof: await L.createProof(v, issuer) };
    };
    const vc1 = await issueTo(holder, "TW-2026-QA-0891"), vc2 = await issueTo(holder, "TW-2026-EN-0042");
    const vp = await L.signVp(L.buildVp(holder.did, [vc1, vc2]), holder);
    t("[VP1] proof 為 authentication，verificationMethod 指向 holder DID",
      vp.proof.proofPurpose === "authentication" && vp.proof.verificationMethod.startsWith(holder.did + "#") && !("challenge" in vp.proof));
    let r = await L.verifyVp(vp);
    t("[VP1] 兩張 VC 的 VP 驗證通過（外層 holder 簽章 + 內層 issuer 簽章 + 持有人綁定）", r.fails.length === 0, failsOf(r));
    r = await L.verifyVp(vp);
    t("[VP1] 同一份 VP 再提交一次照樣通過（沒有 challenge/aud → 可被重放）", r.fails.length === 0);

    const notMine = await L.signVp(L.buildVp(holder.did, [await issueTo(stranger, "TW-2026-QA-9999")]), holder);
    r = await L.verifyVp(notMine);
    t("[VP1] 拿別人的 VC 出示 → 持有人綁定失敗", r.fails.some((f) => f.includes("持有人綁定失敗")), failsOf(r));

    const forged = clone(vp);
    forged.holder = stranger.did; // claims to be the stranger but was signed with the holder's key
    r = await L.verifyVp(forged);
    t("[VP1] 冒用別人的 holder DID → VP 簽章失敗", r.fails.some((f) => f.startsWith("[VP 簽章]")), failsOf(r));

    const innerTampered = clone(vp);
    innerTampered.verifiableCredential[0].credentialSubject.scope += "!";
    t("[VP1] 竄改內層 VC → 失敗", (await L.verifyVp(innerTampered)).fails.length > 0);
    const outerTampered = clone(vp);
    outerTampered.verifiableCredential.pop();
    t("[VP1] 抽掉一張 VC → 外層簽章失敗", (await L.verifyVp(outerTampered)).fails.some((f) => f.startsWith("[VP 簽章]")));
    t("[VP1] holder 私鑰不符時拒絕簽 VP", await L.signVp(L.buildVp(holder.did, [vc1]), stranger).then(() => false, () => true));

    // did:ethr holder (secp256k1 suite) also works
    const ethHolder = await ethrM.generate();
    const ethVc = L.buildVc(form, issuer.did, ethHolder.did);
    const ethVp = await L.signVp(L.buildVp(ethHolder.did, [{ ...ethVc, proof: await L.createProof(ethVc, issuer) }]), ethHolder);
    r = await L.verifyVp(ethVp, { rpcUrl: RPC });
    t("[VP1] did:ethr 持有人簽的 VP 也能驗", r.fails.length === 0, failsOf(r));

    /* ---------- VP phase 2: Presentation Request with challenge + audience ---------- */
    let clock = Date.now();
    const customs = new L.Verifier("did:web:customs.example", { ttlMs: 60000, now: () => clock });
    const shop = new L.Verifier("did:web:shop.example", { ttlMs: 60000, now: () => clock });
    const req = customs.createRequest();
    t("[VP2] Presentation Request 含 challenge、domain（= 驗證者識別碼）與期限",
      req.challenge.length >= 20 && req.domain === customs.id && !isNaN(Date.parse(req.expiresAt)));
    const bound = await L.signVp(L.buildVp(holder.did, [vc1]), holder, req);
    t("[VP2] VP 的 proof 綁定 challenge 與 domain", bound.proof.challenge === req.challenge && bound.proof.domain === customs.id);

    const errNames = (res) => (res.errors ?? []).map((e) => e.name);
    r = await shop.verify(bound);
    t("[VP2] 交給非指定的驗證者 → AudienceMismatchError", errNames(r).includes("AudienceMismatchError"), failsOf(r));
    r = await customs.verify(bound);
    t("[VP2] 交給指定的驗證者 → 通過", r.fails.length === 0, failsOf(r));
    r = await customs.verify(bound);
    t("[VP2] 同一份 VP 再交一次 → ChallengeReusedError（防重放）", errNames(r).includes("ChallengeReusedError"), failsOf(r));

    const req2 = customs.createRequest();
    const late = await L.signVp(L.buildVp(holder.did, [vc1]), holder, req2);
    clock += 61000; // past the 60 s lifetime
    r = await customs.verify(late);
    t("[VP2] challenge 過期 → ChallengeExpiredError", errNames(r).includes("ChallengeExpiredError"), failsOf(r));

    const fakeReq = { ...customs.createRequest(), challenge: "made-up-challenge-value" };
    r = await customs.verify(await L.signVp(L.buildVp(holder.did, [vc1]), holder, fakeReq));
    t("[VP2] 自己編的 challenge → ChallengeMismatchError", errNames(r).includes("ChallengeMismatchError"), failsOf(r));
    r = await customs.verify(vp);
    t("[VP2] 第一階段的靜態 VP → 被第二階段驗證者拒絕", errNames(r).includes("ChallengeMismatchError") && errNames(r).includes("AudienceMismatchError"));

    const req3 = customs.createRequest();
    const retargeted = await L.signVp(L.buildVp(holder.did, [vc1]), holder, req3);
    retargeted.proof.domain = shop.id; // try to redirect it after signing
    r = await shop.verify(retargeted);
    t("[VP2] 簽完再改 domain → 簽章失敗", r.fails.some((f) => f.startsWith("[VP 簽章]")), failsOf(r));
    r = await customs.verify(await L.signVp(L.buildVp(holder.did, [vc1]), holder, req3));
    t("[VP2] 被拒的嘗試不會用掉 challenge，正確的 VP 仍可通過", r.fails.length === 0, failsOf(r));

    /* ---------- Selective disclosure: SD-JWT VC (same issuer and holder DIDs) ---------- */
    const holderKid = holder.did + "#" + holder.did.slice("did:key:".length);
    const sdCred = await L.sdJwtFromVc(vc1, issuer, { holderKid });
    const parts = L.sdParts(sdCred);
    const { header: sh, payload: sp } = L.sdDecodeJwt(parts.jwt);
    t("[SD-JWT] 從 W3C VC 簽出 SD-JWT VC：typ dc+sd-jwt、EdDSA、kid 是發證者金鑰、cnf 綁持有人、jti = VC id",
      sh.typ === "dc+sd-jwt" && sh.alg === "EdDSA" && sh.kid.startsWith(issuer.did + "#") && sp.cnf.kid === holderKid &&
      sp.sub === holder.did && sp.jti === vc1.id && sp.iss === issuer.did);
    t("[SD-JWT] 主體欄位都只剩摘要，JWT 本身看不到內容", parts.disclosures.length === 4 && sp._sd.length === 4 && !("scope" in sp) && !parts.jwt.includes("certificateNumber"));
    const { disclosable } = await L.sdJwtClaims(sdCred);
    t("[SD-JWT] 可選擇的欄位 = 主體的 4 個欄位（id 變成 sub）", disclosable.map((d) => d.path).sort().join() === "certificateNumber,certificationStandard,name,scope");
    r = await L.sdJwtVerify(sdCred);
    t("[SD-JWT] 全部揭露時驗證通過，內容與 W3C 版本相同", r.fails.length === 0 && r.claims.certificateNumber === vc1.credentialSubject.certificateNumber && r.hidden === 0, failsOf(r));
    t("[SD-JWT] 演算法外框：sdFrame 把路徑轉成揭露框架", JSON.stringify(L.sdFrame(["a", "b.c", "b.d"])) === '{"a":true,"b":{"c":true,"d":true}}');

    let sreq = customs.createRequest();
    const sdPres = await L.sdJwtPresent(sdCred, ["certificationStandard", "scope"], { holderKeys: holder, request: sreq });
    r = await customs.verifySdJwt(sdPres);
    t("[SD-JWT] 只揭露標準與範圍 + KB-JWT → 海關驗證通過，看不到證書編號與名稱",
      r.fails.length === 0 && Object.keys(r.claims).sort().join() === "certificationStandard,scope" && r.hidden === 2 && r.disclosed === 2, failsOf(r));
    r = await customs.verifySdJwt(sdPres);
    t("[SD-JWT] 同一份出示再交一次 → ChallengeReusedError", errNames(r).includes("ChallengeReusedError"));
    r = await shop.verifySdJwt(sdPres);
    t("[SD-JWT] 交給零售商 → AudienceMismatchError", errNames(r).includes("AudienceMismatchError"));
    r = await customs.verifySdJwt(await L.sdJwtPresent(sdCred, ["scope"]));
    t("[SD-JWT] 沒有 KB-JWT → 拒絕", r.fails.some((f) => f.includes("KB-JWT")) && errNames(r).includes("ChallengeMismatchError"));

    sreq = customs.createRequest();
    const p2 = await L.sdJwtPresent(sdCred, ["scope"], { holderKeys: holder, request: sreq });
    const extra = parts.disclosures.find((d) => Buffer.from(d, "base64url").toString().includes("certificateNumber"));
    const p2s = p2.split("~");
    r = await customs.verifySdJwt([p2s[0], extra, ...p2s.slice(1)].join("~"));
    t("[SD-JWT] 簽完 KB-JWT 再多塞一個揭露 → sd_hash 不符", r.fails.some((f) => f.includes("sd_hash")), failsOf(r));
    const forgedDisc = Buffer.from(JSON.stringify(["c2FsdA", "scope", "全部"])).toString("base64url");
    r = await L.sdJwtVerify([p2s[0], forgedDisc, ""].join("~"));
    t("[SD-JWT] 偽造的揭露（摘要不在簽過的 JWT 裡）→ 失敗", r.fails.length > 0, failsOf(r));
    let an = await L.sdJwtAnatomy(sdCred);
    t("[SD-JWT 結構圖] 持有人的完整版本：4 個摘要都對上揭露（salt、欄位、值），沒有 KB-JWT",
      an.header.typ === "dc+sd-jwt" && an.slots.length === 4 && an.slots.every((x) => x.disclosure && x.path === "") &&
      an.disclosures.every((d) => d.matched && d.salt && d.name === d.path) && an.kb === null && an.alg === "sha-256");
    an = await L.sdJwtAnatomy(p2);
    t("[SD-JWT 結構圖] 只出示範圍：1 個摘要對上、3 個沒揭露；KB-JWT 的 sd_hash 對得上",
      an.slots.filter((x) => x.disclosure).map((x) => x.disclosure.name).join() === "scope" && an.slots.filter((x) => !x.disclosure).length === 3 &&
      an.kb.sdHashOk && an.kb.payload.aud === sreq.domain && an.kb.payload.nonce === sreq.challenge);
    an = await L.sdJwtAnatomy([p2s[0], extra, ...p2s.slice(1)].join("~"));
    t("[SD-JWT 結構圖] 事後塞進揭露 → 標出 sd_hash 不符", an.kb.sdHashOk === false && an.disclosures.length === 2);
    an = await L.sdJwtAnatomy([p2s[0], forgedDisc, ""].join("~"));
    t("[SD-JWT 結構圖] 偽造的揭露 → 找不到對應的摘要", an.disclosures[0].matched === false && an.disclosures[0].name === "scope");
    const [h0, pl0, sg0] = parts.jwt.split(".");
    const plBad = Buffer.from(JSON.stringify({ ...sp, sub: stranger.did })).toString("base64url");
    r = await L.sdJwtVerify([`${h0}.${plBad}.${sg0}`, ...parts.disclosures, ""].join("~"));
    t("[SD-JWT] 改 JWT 本體 → 發證者簽章失敗", r.fails.some((f) => f.includes("簽章")), failsOf(r));
    t("[SD-JWT] 持有人金鑰不是 cnf 綁定的 → 拒絕產生出示", await L.sdJwtPresent(sdCred, ["scope"], { holderKeys: stranger, request: customs.createRequest() }).then(() => false, (e) => e.message.includes("綁定")));
    sreq = customs.createRequest();
    const thief = { ...stranger, verificationMethod: holderKid }; // claims the holder's kid, signs with its own key
    r = await customs.verifySdJwt(await L.sdJwtPresent(sdCred, ["scope"], { holderKeys: thief, request: sreq }));
    t("[SD-JWT] 別人冒用持有人的 kid 簽 KB-JWT → 簽章失敗，challenge 不被用掉", r.fails.length > 0 && !errNames(r).includes("ChallengeReusedError"), failsOf(r));
    r = await customs.verifySdJwt(await L.sdJwtPresent(sdCred, ["scope"], { holderKeys: holder, request: sreq }));
    t("[SD-JWT] 之後持有人本人回應同一個請求 → 通過", r.fails.length === 0, failsOf(r));
    t("[SD-JWT] 發證者私鑰與 VC issuer 不符時拒絕簽", await L.sdJwtFromVc(vc1, stranger, { holderKid }).then(() => false, () => true));
    const expiredSd = await L.sdJwtIssue({ vct: "urn:x:T", claims: { a: 1 }, validUntil: "2020-01-01T00:00:00Z" }, issuer);
    t("[SD-JWT] 已過期（exp）→ 失敗", (await L.sdJwtVerify(expiredSd)).fails.some((f) => f.includes("過期")));
    const ethIssuer = await ethrM.generate();
    t("[SD-JWT] did:ethr（secp256k1）發證者 → 拒絕（本 demo 只做 EdDSA）", await L.sdJwtIssue({ vct: "urn:x:T", claims: { a: 1 } }, ethIssuer).then(() => false, (e) => e.message.includes("Ed25519")));
    const ev = await L.VcEngine.sdJwt.verify(sdCred);
    t("[SD-JWT] VcEngine.sdJwt.verify：[SD-JWT] 標籤＋狀態（沒有 credentialStatus → ℹ）", ev.verdict === "valid" &&
      ev.passes.every((p) => p.startsWith("[SD-JWT]")) && ev.infos.some((i) => i.startsWith("[狀態]")), failsOf(ev));
  }

  /* ---------- VCs signed by the pre-refactor code still verify (format compatibility) ---------- */
  for (const { kind, vc: old } of JSON.parse(read("test/fixtures.json"))) {
    const r = await L.verifyProof(old, { rpcUrl: L.ETHR.defaultRpc });
    t(`舊版 VC（${kind}）新程式驗證通過`, r.fails.length === 0, failsOf(r));
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  process.exitCode = failed ? 1 : 0;
})().catch((err) => { console.error(err); process.exitCode = 1; });
