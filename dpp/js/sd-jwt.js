/* Selective disclosure with SD-JWT VC (IETF draft-ietf-oauth-sd-jwt-vc, the format EUDI wallets use), built on the
   OpenWallet Foundation library @sd-jwt/sd-jwt-vc. Nothing cryptographic is hand-written here: hashing and Ed25519
   come from WebCrypto, packing / unpacking / key binding from the library.

   How it works: the issuer replaces every disclosable claim with the SHA-256 digest of a "disclosure"
   (base64url of [salt, name, value]) and signs the JWT that holds the digests. The holder keeps the disclosures and,
   when presenting, attaches only the ones it wants to reveal; the verifier recomputes their digests and finds them in
   the signed JWT, so a revealed claim is proven and a hidden one stays a random-looking digest.
   Compact form: <JWT>~<disclosure>~<disclosure>~…~<KB-JWT>. The KB-JWT (key binding) is signed by the holder over
   the verifier's nonce and audience plus sd_hash, the hash of exactly what is presented, so the presentation can't
   be replayed or have disclosures added or removed.

   DIDs: the issuer signs with an Ed25519 key of its DID (header kid = the verificationMethod, payload iss = the DID);
   the holder is bound with cnf.kid = one of its DID's authentication keys. did:key and did:web only (EdDSA). */
"use strict";

const SDJWT = {
  version: "0.23.1",
  module: "https://cdn.jsdelivr.net/npm/@sd-jwt/sd-jwt-vc@0.23.1/+esm", // keep in sync with package.json
  importLib: (url) => import(url), // tests swap in the npm copy
  typ: "dc+sd-jwt",
  vctPrefix: "urn:dpp-demo:vct:",
  lib: null,
};

const sdVct = (type) => SDJWT.vctPrefix + type;
const sdTypeOf = (vct) => String(vct ?? "").split(/[:/#]/).pop();
const sdJson = (b64) => JSON.parse(new TextDecoder().decode(base64urlDecode(b64)));

async function sdLib() {
  SDJWT.lib ??= SDJWT.importLib(SDJWT.module).catch((e) => {
    SDJWT.lib = null;
    throw new Error(`載入 SD-JWT 函式庫失敗（${e.message}）：需要網路連到 cdn.jsdelivr.net`);
  });
  return SDJWT.lib;
}

/* Ed25519 signature over a JWT signing input, base64url (the JWS "EdDSA" algorithm) */
async function sdEdSign(keys, data) {
  if (keys?.cryptosuite !== "eddsa-jcs-2022") throw new Error("SD-JWT 示範只支援 Ed25519 金鑰（did:key、did:web）");
  return base64urlEncode(new Uint8Array(await crypto.subtle.sign(ED25519, keys.privateKey, new TextEncoder().encode(data))));
}
async function sdEdVerify(pub, data, sig) {
  try {
    const key = await crypto.subtle.importKey("raw", pub, ED25519, false, ["verify"]);
    return await crypto.subtle.verify(ED25519, key, base64urlDecode(sig), new TextEncoder().encode(data));
  } catch {
    return false;
  }
}
const sdKid = (keys) => keys.verificationMethod ?? keys.did + "#" + SUITES[keys.cryptosuite].fragment(keys.did);

async function sdInstance({ signKeys, holderKeys, issuerPub, holderPub } = {}) {
  const { SDJwtVcInstance } = await sdLib();
  return new SDJwtVcInstance({
    hasher: async (data) => new Uint8Array(await crypto.subtle.digest("SHA-256", typeof data === "string" ? new TextEncoder().encode(data) : data)),
    hashAlg: "sha-256",
    saltGenerator: (n) => base64urlEncode(crypto.getRandomValues(new Uint8Array(n))),
    signAlg: "EdDSA",
    signer: signKeys && ((data) => sdEdSign(signKeys, data)),
    kbSignAlg: "EdDSA",
    kbSigner: holderKeys && ((data) => sdEdSign(holderKeys, data)),
    verifier: issuerPub && ((data, sig) => sdEdVerify(issuerPub, data, sig)),
    kbVerifier: holderPub && ((data, sig) => sdEdVerify(holderPub, data, sig)),
  });
}

/* Issue. claims: the credential's own claims; frame: which of them are disclosable (library format, e.g.
   { _sd: ["name", "scope"] } or nested { tiers: { restricted: { _sd: [...] } } }). Registered claims (iss, vct, iat,
   nbf, exp, sub, cnf, jti) and credentialStatus are never disclosable: verifiers always need them. */
async function sdJwtIssue({ vct, claims = {}, frame = { _sd: Object.keys(claims) }, holder, holderKid, validFrom, validUntil, id, status }, keys) {
  if (!keys?.did) throw new Error("請先生成發證者（issuer）DID");
  const sec = (iso) => Math.floor(Date.parse(iso) / 1000);
  const payload = {
    iss: keys.did,
    vct,
    iat: Math.floor(Date.now() / 1000),
    ...(validFrom && { nbf: sec(validFrom) }),
    ...(validUntil && { exp: sec(validUntil) }),
    ...(id && { jti: id }),
    ...(holder && { sub: holder }),
    ...(holderKid && { cnf: { kid: holderKid } }),
    ...(status && { credentialStatus: status }),
    ...claims,
  };
  const sd = await sdInstance({ signKeys: keys });
  return sd.issue(payload, frame, { header: { kid: sdKid(keys) } });
}

/* A W3C VC's content as an SD-JWT VC from the same issuer: subject claims disclosable, id / dates / status shared,
   so revoking the W3C version (same status entries) revokes this one too */
async function sdJwtFromVc(vc, keys, { holderKid } = {}) {
  const { id: subjectId, ...claims } = vc.credentialSubject ?? {};
  if (keys?.did !== vc.issuer) throw new Error("頁面上的發證者私鑰與這張 VC 的 issuer 不符");
  return sdJwtIssue({
    vct: sdVct([].concat(vc.type).filter((t) => t !== "VerifiableCredential").at(-1) ?? "VerifiableCredential"),
    claims, holder: subjectId, holderKid, validFrom: vc.validFrom, validUntil: vc.validUntil, id: vc.id, status: vc.credentialStatus,
  }, keys);
}

/* Split <JWT>~<d1>~…~<dn>~<KB-JWT?> */
function sdParts(compact) {
  const parts = String(compact ?? "").trim().split("~");
  if (parts.length < 2 || parts[0].split(".").length !== 3) throw new Error("不是 SD-JWT（格式應為 JWT~揭露~…~）");
  const kb = parts.at(-1);
  return { jwt: parts[0], disclosures: parts.slice(1, -1).filter(Boolean), kb: kb || null };
}
const sdDecodeJwt = (jwt) => { const [h, p] = jwt.split("."); return { header: sdJson(h), payload: sdJson(p) }; };

/* What the holder can choose from: every disclosable claim with its path ("scope", "tiers.restricted.hazard") */
async function sdJwtClaims(compact) {
  const sd = await sdInstance();
  const [claims, paths] = await Promise.all([sd.getClaims(compact), sd.presentableKeys(compact)]);
  const at = (path) => path.split(".").reduce((o, k) => o?.[k], claims);
  return { claims, disclosable: paths.map((path) => ({ path, value: at(path) })) };
}
/* ["scope", "tiers.restricted.hazard"] → { scope: true, tiers: { restricted: { hazard: true } } } */
function sdFrame(paths) {
  const frame = {};
  for (const p of paths) {
    const keys = p.split(".");
    let o = frame;
    keys.slice(0, -1).forEach((k) => { o = o[k] = o[k] === true ? {} : (o[k] ?? {}); });
    o[keys.at(-1)] = true;
  }
  return frame;
}

/* Holder side: keep only the chosen disclosures; with holderKeys, add a KB-JWT bound to the verifier's request */
async function sdJwtPresent(compact, paths, { holderKeys, request } = {}) {
  if (holderKeys && !request) throw new Error("SD-JWT 的持有人綁定（KB-JWT）一定要回應驗證者的請求：需要 nonce 與受眾");
  if (holderKeys) {
    const cnf = sdDecodeJwt(sdParts(compact).jwt).payload.cnf?.kid;
    if (cnf && cnf !== sdKid(holderKeys)) throw new Error(`這張 SD-JWT 綁定的持有人金鑰是 ${cnf}，不是目前的 ${sdKid(holderKeys)}`);
  }
  const sd = await sdInstance({ holderKeys });
  const kb = holderKeys && { payload: { iat: Math.floor(Date.now() / 1000), aud: request.domain, nonce: request.challenge } };
  return sd.present(compact, sdFrame(paths), kb ? { kb } : undefined);
}

/* The Ed25519 public key behind kid (<did>#<fragment>), which must belong to `did` and be listed under `purpose` */
async function sdKeyOf(r, kid, did, purpose, label) {
  if (!r.check(typeof kid === "string" && kid.includes("#") && kid.slice(0, kid.indexOf("#")) === did,
    `${label}金鑰 ${kid} 屬於 ${did}`, `${label}金鑰 ${kid} 不是 ${did} 的金鑰（kid 必須是 <DID>#<fragment>）`)) return null;
  let method, didInfo;
  try {
    method = didMethodOf(did);
    didInfo = method.parse(did);
  } catch (e) {
    r.fails.push(`${label} DID 非法：${e.message}`);
    return null;
  }
  if (!method.ed25519Key) { r.fails.push(`${method.name} 不使用 Ed25519 金鑰，本 demo 的 SD-JWT 只支援 EdDSA`); return null; }
  return method.ed25519Key(r, { did, didInfo, fragment: kid.slice(kid.indexOf("#") + 1), purpose });
}

const SD_ERRORS = [
  [/Invalid JWT Signature/i, "簽章驗證失敗：JWT 被改過，或不是這把金鑰簽的"],
  [/sd_hash/i, "KB-JWT 的 sd_hash 不符：出示後又增減或修改了揭露內容"],
  [/Invalid Key Binding Jwt/i, "KB-JWT 格式不對（需要 typ kb+jwt、iat、aud、nonce、sd_hash）"],
  [/exp|expired|tooOld/i, "已過期（exp）或 KB-JWT 太舊"],
  [/nbf|not yet valid/i, "尚未生效（nbf）"],
  [/digest|disclosure/i, "揭露內容和簽過的摘要對不上：揭露被竄改或不屬於這張憑證"],
];
const sdErrorText = (e) => SD_ERRORS.find(([re]) => re.test(e.message))?.[1] ?? e.message;

/* Verify an SD-JWT VC. kb: require key binding (a presentation). Returns report() plus:
   claims (the disclosed view, registered claims removed), payload, header, kbPayload, disclosed / hidden counts. */
async function sdJwtVerify(compact, { kb = false } = {}) {
  const r = report();
  let parts, header, payload;
  try {
    parts = sdParts(compact);
    ({ header, payload } = sdDecodeJwt(parts.jwt));
  } catch (e) {
    r.fails.push("無法解析：" + e.message);
    return r;
  }
  r.check(header.typ === SDJWT.typ, `typ 為 ${SDJWT.typ}（SD-JWT VC）`, `typ 應為 ${SDJWT.typ}（實際 ${header.typ}）`);
  if (!r.check(header.alg === "EdDSA", "演算法 EdDSA（Ed25519）", `本 demo 只支援 EdDSA（實際 ${header.alg}）`)) return r;
  r.check(typeof payload.vct === "string", `vct（憑證類型）：${payload.vct}`, "缺少 vct（憑證類型）");
  if (!r.check(typeof payload.iss === "string" && payload.iss.startsWith("did:"), `發證者 ${payload.iss}`, "iss 必須是發證者的 DID")) return r;
  const issuerPub = await sdKeyOf(r, header.kid, payload.iss, "assertionMethod", "發證者");
  if (!issuerPub) return r;

  let kbPayload = null, holderPub;
  if (kb) {
    if (!r.check(!!parts.kb, "附有 KB-JWT（持有人綁定）", "沒有 KB-JWT：無法證明是持有人本人、為這次請求出示的")) return r;
    try { kbPayload = sdDecodeJwt(parts.kb).payload; } catch { r.fails.push("KB-JWT 無法解析"); return r; }
    const cnfKid = payload.cnf?.kid;
    if (!r.check(typeof cnfKid === "string", `憑證綁定持有人金鑰 ${cnfKid}`, "憑證沒有 cnf.kid：發證時沒有綁定持有人")) return r;
    const holderDid = cnfKid.slice(0, cnfKid.indexOf("#"));
    if (payload.sub !== undefined) r.check(payload.sub === holderDid, "持有人綁定：cnf 的金鑰屬於憑證主體 sub", `cnf 的金鑰屬於 ${holderDid}，不是主體 ${payload.sub}`);
    holderPub = await sdKeyOf(r, cnfKid, holderDid, "authentication", "持有人");
    if (!holderPub) return r;
  }

  let res;
  try {
    const sd = await sdInstance({ issuerPub, holderPub });
    // The nonce is checked by the Verifier (single-use, expiry, typed errors); here the library checks the signatures,
    // every disclosure against the signed digests, exp / nbf, and sd_hash
    res = await sd.verify(compact, { ...(kb && { keyBindingNonce: kbPayload.nonce }), disableStatusVerification: true });
  } catch (e) {
    r.fails.push(sdErrorText(e));
    return r;
  }
  r.passes.push("發證者簽章正確（EdDSA）", `揭露的 ${parts.disclosures.length} 個欄位都對得上簽過的摘要`);
  if (kb) r.passes.push("KB-JWT 由持有人金鑰簽署，sd_hash 與出示內容相符");
  const total = (function count(o) {
    if (Array.isArray(o)) return o.reduce((n, x) => n + (isPlainObject(x) && "..." in x ? 1 : count(x)), 0);
    if (!isPlainObject(o)) return 0;
    return (Array.isArray(o._sd) ? o._sd.length : 0) + Object.entries(o).filter(([k]) => k !== "_sd").reduce((n, [, v]) => n + count(v), 0);
  })(payload);
  const { iss, vct, iat, nbf, exp, sub, cnf, jti, credentialStatus, _sd_alg, ...claims } = res.payload;
  return Object.assign(r, { header, payload: res.payload, claims, kbPayload, disclosed: parts.disclosures.length, hidden: Math.max(0, total - parts.disclosures.length) });
}

/* The SD-JWT's status entries, checked by the same handlers as a W3C VC (STATUS_METHODS), on a VC-shaped view.
   On-chain records hold the W3C version's digest, so that comparison is skipped here. */
function sdStatusView(payload) {
  return { id: payload.jti, issuer: payload.iss, credentialStatus: payload.credentialStatus };
}

/* Anatomy of an SD-JWT, for the visualisation (js/sd-view.js): decodes every part and links each disclosure to the
   digest slot it fills in the signed JWT. Nothing here is a verification: sdJwtVerify does that. Returns
   { header, payload, alg, slots: [{ path, digest, array, disclosure }], disclosures: [{ index, raw, salt, name,
   value, digest, path, matched }], kb: { header, payload, sdHash, sdHashOk } | null, lengths }. */
async function sdJwtAnatomy(compact) {
  const parts = sdParts(compact);
  const { header, payload } = sdDecodeJwt(parts.jwt);
  const digestOf = async (raw) => base64urlEncode(await sha256(raw));
  const disclosures = await Promise.all(parts.disclosures.map(async (raw, index) => {
    let arr;
    try { arr = sdJson(raw); } catch { arr = null; }
    const ok = Array.isArray(arr) && (arr.length === 3 || arr.length === 2);
    return { index, raw, salt: ok ? arr[0] : null, name: ok && arr.length === 3 ? arr[1] : null,
      value: ok ? arr.at(-1) : null, digest: await digestOf(raw), path: null, matched: false, malformed: !ok };
  }));
  const byDigest = new Map(disclosures.map((d) => [d.digest, d]));
  const slots = [];
  // Walk the signed payload and every revealed value: each _sd entry (object claim) or {"...": digest} (array
  // element) is a slot; a revealed disclosure fills it and may hold further slots of its own
  const walk = (node, path) => {
    if (Array.isArray(node)) {
      node.forEach((x, i) => {
        if (isPlainObject(x) && typeof x["..."] === "string" && Object.keys(x).length === 1) fill(x["..."], `${path}[${i}]`, true);
        else walk(x, `${path}[${i}]`);
      });
    } else if (isPlainObject(node)) {
      for (const dg of Array.isArray(node._sd) ? node._sd : []) fill(dg, path, false);
      for (const [k, v] of Object.entries(node)) if (k !== "_sd") walk(v, path ? `${path}.${k}` : k);
    }
  };
  const fill = (digest, parent, array) => {
    const d = byDigest.get(digest);
    const slot = { path: parent, digest, array, disclosure: d ?? null };
    slots.push(slot);
    if (!d || d.matched) return;
    d.matched = true;
    d.path = array ? parent : parent ? `${parent}.${d.name}` : d.name;
    walk(d.value, d.path);
  };
  walk(payload, "");

  let kb = null;
  if (parts.kb) {
    try {
      const { header: h, payload: p } = sdDecodeJwt(parts.kb);
      const presented = String(compact).trim().slice(0, -parts.kb.length);
      const sdHash = await digestOf(presented);
      kb = { header: h, payload: p, sdHash, sdHashOk: p.sd_hash === sdHash };
    } catch {
      kb = { header: null, payload: null, sdHash: null, sdHashOk: false };
    }
  }
  return { header, payload, alg: payload._sd_alg ?? "sha-256", slots, disclosures, kb,
    lengths: { jwt: parts.jwt.length, disclosures: parts.disclosures.map((d) => d.length), kb: parts.kb?.length ?? 0 } };
}
