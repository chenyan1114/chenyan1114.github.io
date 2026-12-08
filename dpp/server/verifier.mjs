/* OpenID4VP verifier: asks an EUDI wallet to present the ISO certificate (SD-JWT VC) and checks it.
   The request carries a single-use nonce (= the assignment's challenge) and the verifier's client_id (= audience);
   the wallet answers with the SD-JWT VC plus a Key Binding JWT whose `nonce` and `aud` must match.
   Typed errors mirror Part A: AudienceMismatchError, ChallengeMismatchError, ChallengeReusedError, ChallengeExpiredError.
   The credential's Token Status List entry is checked too: revoked or suspended credentials fail. */
import { randomBytes } from "node:crypto";
import { Openid4vpVerifier, calculateX509HashClientIdPrefixValue } from "@openid4vc/openid4vp";
import { SDJwtVcInstance } from "@sd-jwt/sd-jwt-vc";
import { digest } from "@sd-jwt/crypto-nodejs";
import { compactVerify, importJWK } from "jose";

const REQUEST_TTL_MS = 5 * 60 * 1000;
const DCQL_ID = "iso_certificate";
export const CLIENT_ID_PREFIXES = ["x509_san_dns", "x509_hash", "redirect_uri"];

const random = (n = 16) => randomBytes(n).toString("base64url");
const decodePart = (jwt, i) => JSON.parse(Buffer.from(jwt.split(".")[i], "base64url"));

/* Verify a JWS "<header>.<payload>" + signature (as the SD-JWT library hands them over) with a public JWK */
async function verifyEs256(jwk, data, signature) {
  try {
    await compactVerify(`${data}.${signature}`, await importJWK(jwk, "ES256"));
    return true;
  } catch {
    return false;
  }
}

export function createVerifier({ publicUrl, issuerId = publicUrl, serverKey, callbacks, vct, statusList, requestTtlMs = REQUEST_TTL_MS }) {
  const host = new URL(publicUrl).hostname;
  const responseUri = `${publicUrl}/vp/response`;
  const verifier = new Openid4vpVerifier({ callbacks });
  const sdjwt = new SDJwtVcInstance({
    hasher: digest,
    // Issuer signature: this demo trusts credentials signed by its own issuer key
    verifier: (data, signature) => verifyEs256(serverKey.publicJwk, data, signature),
    // Key Binding JWT: signed by the holder key the credential is bound to (cnf.jwk)
    kbVerifier: (data, signature, payload) => verifyEs256(payload.cnf.jwk, data, signature),
    // Token Status List: our own list is read directly; it must be signed by the issuer key like the credential
    statusListFetcher: async (uri) => (uri === statusList?.uri ? statusList.token() : (await fetch(uri)).text()),
    statusVerifier: (data, signature) => verifyEs256(serverKey.publicJwk, data, signature),
    statusValidator: async (status, { idx }) => {
      if (status === 1) throw new Error(`憑證已被發證者撤銷（狀態清單 idx ${idx}）`);
      if (status === 2) throw new Error(`憑證目前被發證者暫停（狀態清單 idx ${idx}）`);
      if (status !== 0) throw new Error(`狀態清單上的狀態是 0x${status.toString(16)}，不是有效`);
    },
  });
  const sessions = new Map(); // id (= state) → { shareId?, nonce, clientId, payload, jarJwt, createdAt, expiresAt, status, report }
  const shares = new Map(); // shareId → client_id prefix of a request QR code that everyone can scan

  async function clientIdFor(prefix) {
    if (prefix === "x509_san_dns") return `x509_san_dns:${host}`;
    if (prefix === "x509_hash") return `x509_hash:${await calculateX509HashClientIdPrefixValue({ x509Certificate: serverKey.certDerB64, hash: callbacks.hash })}`;
    if (prefix === "redirect_uri") return `redirect_uri:${responseUri}`;
    throw new Error(`不支援的 client_id 前綴：${prefix}`);
  }

  return {
    /* Called by the demo page: create a presentation request for the wallet to scan */
    async createRequest({ clientIdPrefix = "x509_san_dns" } = {}, shareId) {
      const id = random(9);
      const nonce = random();
      const clientId = await clientIdFor(clientIdPrefix);
      const signed = clientIdPrefix.startsWith("x509");
      const { authorizationRequest, authorizationRequestPayload, jar } = await verifier.createOpenId4vpAuthorizationRequest({
        authorizationRequestPayload: {
          response_type: "vp_token",
          client_id: clientId,
          response_mode: "direct_post",
          response_uri: responseUri,
          nonce,
          state: id,
          dcql_query: {
            credentials: [{
              id: DCQL_ID,
              format: "dc+sd-jwt",
              meta: { vct_values: [vct] },
              claims: ["certificationStandard", "certificateNumber", "scope", "validUntil"].map((k) => ({ path: [k] })),
            }],
          },
          client_metadata: {
            client_name: "DPP Demo 驗證者",
            logo_uri: `${publicUrl}/img/icon.png`,
            vp_formats_supported: { "dc+sd-jwt": { "sd-jwt_alg_values": ["ES256"], "kb-jwt_alg_values": ["ES256"] } },
          },
        },
        // x509 prefixes require a signed request object (JAR) fetched from request_uri; redirect_uri must stay unsigned
        jar: signed ? { requestUri: `${publicUrl}/vp/request/${id}`, jwtSigner: { method: "x5c", x5c: [serverKey.certDerB64], alg: "ES256" }, expiresInSeconds: 300 } : undefined,
      });
      sessions.set(id, {
        shareId, nonce, clientId, payload: authorizationRequestPayload, jarJwt: jar?.authorizationRequestJwt,
        createdAt: Date.now(), expiresAt: Date.now() + requestTtlMs, status: "pending",
      });
      return { id, authorizationRequest, clientId, nonce };
    },

    /* Called by the demo page: a QR code everyone can scan. It holds only request_uri;
       every fetch of that URI (= every scan) opens a new session with its own nonce and state */
    async createSharedRequest({ clientIdPrefix = "x509_san_dns" } = {}) {
      if (!clientIdPrefix.startsWith("x509")) throw Object.assign(new Error("全場共用的 QR code 需要簽章的請求物件（x509 前綴）"), { status: 400 });
      const id = random(9);
      const clientId = await clientIdFor(clientIdPrefix);
      shares.set(id, clientIdPrefix);
      const query = new URLSearchParams({ client_id: clientId, request_uri: `${publicUrl}/vp/shared/${id}` });
      return { id, authorizationRequest: `openid4vp://?${query}`, clientId };
    },

    /* GET|POST /vp/shared/:shareId (wallet) */
    async sharedRequestObject(shareId) {
      const prefix = shares.get(shareId);
      if (!prefix) return null;
      const { id } = await this.createRequest({ clientIdPrefix: prefix }, shareId);
      return sessions.get(id).jarJwt;
    },

    /* Answered shared-request sessions, newest first, for the page's live results */
    feed() {
      return [...sessions.values()].filter((s) => s.shareId && s.report)
        .map(({ createdAt, status, report }) => ({ createdAt, status, report })).reverse();
    },

    requestObject(id) {
      return sessions.get(id)?.jarJwt ?? null;
    },

    status(id) {
      const s = sessions.get(id);
      return s ? { status: s.status, report: s.report, replayReport: s.replayReport, clientId: s.clientId } : null;
    },

    /* POST /vp/response (direct_post): the wallet's answer */
    async receiveResponse(body) {
      const s = sessions.get(body.state);
      if (!s) throw Object.assign(new Error("invalid_request: 找不到對應的請求（state）"), { status: 400 });
      const r = { fails: [], warns: [], passes: [], errors: [], claims: null };
      const typed = (name, message) => { r.errors.push(name); r.fails.push(`${name}：${message}`); };

      if (s.status !== "pending") {
        typed("ChallengeReusedError", "這個請求已經處理過：同一份回應被重複提交（重放攻擊）");
        s.replayReport = r; // shown to the demo page; the original result stays as it was
        throw Object.assign(new Error("invalid_request: 請求已使用"), { status: 400 });
      }
      if (Date.now() > s.expiresAt) {
        typed("ChallengeExpiredError", "請求已過期");
        s.status = "failed";
        s.report = r;
        throw Object.assign(new Error("invalid_request: 請求已過期"), { status: 400 });
      }

      try {
        const parsed = await verifier.parseOpenid4vpAuthorizationResponse({ authorizationResponse: body, authorizationRequestPayload: s.payload, callbacks });
        const presentations = parsed.dcql?.presentations ?? verifier.parseDcqlVpToken(body.vp_token);
        const list = [].concat(presentations[DCQL_ID] ?? []);
        if (!list.length) throw new Error(`回應裡沒有 ${DCQL_ID}`);
        r.passes.push(`收到 ${list.length} 份 SD-JWT VC 出示`);

        for (const presentation of list) {
          const kbJwt = String(presentation).split("~").pop();
          if (!kbJwt.includes(".")) { r.fails.push("缺少 Key Binding JWT：無法證明出示者握有憑證綁定的金鑰"); continue; }
          const kb = decodePart(kbJwt, 1);
          // Audience: OpenID4VP 1.0 uses the full client_id; some draft wallets send it without the prefix
          const audOk = kb.aud === s.clientId || kb.aud === s.clientId.slice(s.clientId.indexOf(":") + 1);
          if (audOk) r.passes.push(`受眾正確：KB-JWT aud = ${kb.aud}`);
          else typed("AudienceMismatchError", `這份出示是給 ${kb.aud} 的，不是給我（${s.clientId}）`);
          if (kb.nonce === s.nonce) r.passes.push("nonce（challenge）正確、第一次使用");
          else typed("ChallengeMismatchError", "nonce 不是這次請求發出的");
          if (!audOk || kb.nonce !== s.nonce) continue;

          const verified = await sdjwt.verify(presentation, {
            keyBindingNonce: s.nonce,
            expectedKeyBindingAudience: kb.aud,
            keyBindingMaxAgeSeconds: 300,
            requiredClaimKeys: ["certificationStandard", "certificateNumber"],
            expectedVct: vct,
          });
          if (verified.payload.iss !== issuerId) throw new Error(`發證單位 ${verified.payload.iss} 不是 ${issuerId}`);
          r.passes.push(`發證單位簽章正確：${issuerId}`, "Key Binding 正確：出示者握有憑證綁定的金鑰", "sd_hash 正確：出示內容未被竄改");
          const sl = verified.payload.status?.status_list;
          if (sl) r.passes.push(`狀態清單：有效，沒有被撤銷或暫停（idx ${sl.idx}）`);
          else r.warns.push("憑證沒有狀態清單欄位：發證者無法撤銷它");
          const { iss, iat, vct: t, cnf, _sd_alg, status, ...claims } = verified.payload;
          r.claims = claims;
        }
      } catch (e) {
        r.fails.push("驗證失敗：" + (e.message ?? e));
      }
      s.status = r.fails.length ? "failed" : "verified";
      s.report = r;
      return {};
    },
  };
}
