/* OpenID4VCI issuer (pre-authorized code flow): turns the ISO certificate into an SD-JWT VC for an EUDI wallet.
   Protocol handling comes from @openid4vc/* (OpenID4VCI 1.0, backwards compatible with drafts 15/14/13),
   the credential itself from @sd-jwt/sd-jwt-vc. Every claim is selectively disclosable. Each credential gets an
   index in the Token Status List (status.mjs), so the issuer can revoke or suspend it later. */
import { randomBytes } from "node:crypto";
import { Openid4vciIssuer, Openid4vciVersion } from "@openid4vc/openid4vci";
import { Oauth2AuthorizationServer, Oauth2ResourceServer, preAuthorizedCodeGrantIdentifier } from "@openid4vc/oauth2";
import { SDJwtVcInstance } from "@sd-jwt/sd-jwt-vc";
import { digest, generateSalt } from "@sd-jwt/crypto-nodejs";
import { SignJWT } from "jose";

export const CREDENTIAL_CONFIG_ID = "IsoCertificate";
const ISO_CLAIMS = [
  ["certificationStandard", "驗證標準", "Certification standard"],
  ["certificateNumber", "證書編號", "Certificate number"],
  ["scope", "驗證範圍", "Scope"],
  ["holderName", "持有組織", "Holder"],
  ["validUntil", "有效期限", "Valid until"],
];
const OFFER_TTL_MS = 10 * 60 * 1000;
const NONCE_TTL_S = 300;

const random = (n = 32) => randomBytes(n).toString("base64url");
const requestLike = (req, url) => ({ method: req.method, url, headers: new Headers(req.headers) });

export function createIssuer({ publicUrl, issuerId = publicUrl, serverKey, callbacks, vct, statusList }) {
  const issuer = new Openid4vciIssuer({ callbacks });
  const authServer = new Oauth2AuthorizationServer({ callbacks });
  const resourceServer = new Oauth2ResourceServer({ callbacks });
  const signer = { method: "jwk", publicJwk: serverKey.publicJwk, alg: "ES256" };

  const logo = { uri: `${publicUrl}/img/icon.png`, alt_text: "DPP Demo" };
  const display = (zh, en, extra = {}) => [{ name: zh, locale: "zh-TW", ...extra }, { name: en, locale: "en", ...extra }];
  const credentialDisplay = display("ISO 管理系統驗證證書", "ISO Management System Certificate", { logo, background_color: "#1d4ed8", text_color: "#ffffff" });
  const claims = ISO_CLAIMS.map(([key, zh, en]) => ({ path: [key], display: display(zh, en) }));

  const authorizationServerMetadata = authServer.createAuthorizationServerMetadata({
    issuer: publicUrl,
    token_endpoint: `${publicUrl}/token`,
    jwks_uri: `${publicUrl}/.well-known/jwks.json`,
    grant_types_supported: [preAuthorizedCodeGrantIdentifier],
    "pre-authorized_grant_anonymous_access_supported": true,
  });
  const credentialIssuer = issuer.createCredentialIssuerMetadata({
    credential_issuer: publicUrl,
    credential_endpoint: `${publicUrl}/credential`,
    nonce_endpoint: `${publicUrl}/nonce`,
    display: display("DPP Demo 驗證公司", "DPP Demo Certification Body", { logo }),
    credential_configurations_supported: {
      [CREDENTIAL_CONFIG_ID]: {
        format: "dc+sd-jwt",
        vct,
        cryptographic_binding_methods_supported: ["jwk"],
        credential_signing_alg_values_supported: ["ES256"],
        proof_types_supported: { jwt: { proof_signing_alg_values_supported: ["ES256"] } },
        credential_metadata: { display: credentialDisplay, claims }, // OpenID4VCI 1.0
        display: credentialDisplay, // draft 15 and earlier read these at the top level
        claims,
      },
    },
  });
  const issuerMetadata = {
    originalDraftVersion: Openid4vciVersion.V1,
    credentialIssuer,
    authorizationServers: [authorizationServerMetadata],
    knownCredentialConfigurations: issuer.getKnownCredentialConfigurationsSupported(credentialIssuer),
  };

  const sdjwt = new SDJwtVcInstance({
    hasher: digest,
    hashAlg: "sha-256",
    saltGenerator: generateSalt,
    signAlg: "ES256",
    signer: async (data) => {
      // SD-JWT library hands over "<header>.<payload>"; reuse jose to produce the ES256 signature
      const [h, p] = data.split(".");
      const jwt = await new SignJWT(JSON.parse(Buffer.from(p, "base64url"))).setProtectedHeader(JSON.parse(Buffer.from(h, "base64url"))).sign(serverKey.privateKey);
      return jwt.split(".")[2];
    },
  });

  const offers = new Map(); // pre-authorized code → { id, shareId?, claims, createdAt, expiresAt, status, credential? }
  const shares = new Map(); // shareId → claims of a QR code that everyone can scan
  const nonces = new Map(); // c_nonce → expiresAt (ms)
  const claimValues = (isoClaims) => {
    const values = Object.fromEntries(ISO_CLAIMS.map(([k]) => [k, String(isoClaims?.[k] ?? "").trim()]).filter(([, v]) => v));
    if (!values.certificationStandard || !values.certificateNumber) throw Object.assign(new Error("缺少 certificationStandard 或 certificateNumber"), { status: 400 });
    return values;
  };
  async function newOffer(claims, shareId) {
    const code = random();
    const id = random(9);
    offers.set(code, { id, shareId, claims, createdAt: Date.now(), expiresAt: Date.now() + OFFER_TTL_MS, status: "offered" });
    const { credentialOffer, credentialOfferObject } = await issuer.createCredentialOffer({
      issuerMetadata,
      credentialConfigurationIds: [CREDENTIAL_CONFIG_ID],
      grants: { [preAuthorizedCodeGrantIdentifier]: { "pre-authorized_code": code } },
      credentialOfferScheme: "openid-credential-offer://",
    });
    return { id, credentialOffer, credentialOfferObject };
  }
  const newNonce = () => { const n = random(); nonces.set(n, Date.now() + NONCE_TTL_S * 1000); return n; };

  return {
    issuerMetadata,
    metadataRoutes: {
      "/.well-known/openid-credential-issuer": () => credentialIssuer,
      "/.well-known/oauth-authorization-server": () => authorizationServerMetadata,
      "/.well-known/jwks.json": () => ({ keys: [serverKey.publicJwk] }),
      // SD-JWT VC issuer key discovery (alternative to the x5c header). Publish this document at
      // <issuerId>/.well-known/jwt-vc-issuer when issuerId is another domain.
      "/.well-known/jwt-vc-issuer": () => ({ issuer: issuerId, jwks: { keys: [serverKey.publicJwk] } }),
    },

    /* Called by the demo page: one offer = one ISO certificate waiting to be picked up by one wallet */
    async createOffer(isoClaims) {
      const { id, credentialOffer } = await newOffer(claimValues(isoClaims));
      return { id, credentialOffer };
    },

    /* Called by the demo page: a QR code everyone can scan. It holds only credential_offer_uri;
       every fetch of that URI (= every scan) mints a fresh single-use pre-authorized code */
    createSharedOffer(isoClaims) {
      const id = random(9);
      shares.set(id, claimValues(isoClaims));
      return { id, credentialOffer: `openid-credential-offer://?credential_offer_uri=${encodeURIComponent(`${publicUrl}/credential-offer/${id}`)}` };
    },

    /* GET /credential-offer/:shareId (wallet) */
    async offerByReference(shareId) {
      const claims = shares.get(shareId);
      return claims ? (await newOffer(claims, shareId)).credentialOfferObject : null;
    },

    /* Shared-offer pickups, newest first, for the page's live results (with each credential's revocation status) */
    feed() {
      return [...offers.values()].filter((o) => o.shareId)
        .map(({ id, createdAt, status, statusIdx }) => ({ id, createdAt, status, credentialStatus: statusIdx === undefined ? null : statusList.get(statusIdx) }))
        .reverse();
    },

    offerStatus(id) {
      const o = [...offers.values()].find((x) => x.id === id);
      return o ? { status: o.status, credential: o.credential, credentialStatus: o.statusIdx === undefined ? null : statusList.get(o.statusIdx) } : null;
    },

    /* POST /api/status/:offerId (demo page): revoke, suspend or reinstate the credential picked up with this offer */
    setCredentialStatus(id, name) {
      const o = [...offers.values()].find((x) => x.id === id);
      if (o?.statusIdx === undefined) throw Object.assign(new Error("找不到這張已發出的憑證"), { status: 404 });
      statusList.set(o.statusIdx, name);
      return { credentialStatus: statusList.get(o.statusIdx) };
    },

    /* POST /token: exchange the pre-authorized code for an access token */
    async token(req, url, body) {
      const request = requestLike(req, url);
      const { grant, accessTokenRequest } = authServer.parseAccessTokenRequest({ request, accessTokenRequest: body, authorizationServerMetadata });
      if (grant.grantType !== preAuthorizedCodeGrantIdentifier) throw Object.assign(new Error("unsupported_grant_type"), { status: 400 });
      const offer = offers.get(grant.preAuthorizedCode);
      if (!offer || offer.status !== "offered") throw Object.assign(new Error("invalid_grant: 預授權碼無效或已使用"), { status: 400 });
      await authServer.verifyPreAuthorizedCodeAccessTokenRequest({
        grant, accessTokenRequest, request, authorizationServerMetadata,
        expectedPreAuthorizedCode: grant.preAuthorizedCode,
        preAuthorizedCodeExpiresAt: new Date(offer.expiresAt),
      });
      offer.status = "token_issued";
      return authServer.createAccessTokenResponse({
        authorizationServer: publicUrl,
        audience: publicUrl,
        subject: grant.preAuthorizedCode,
        expiresInSeconds: 600,
        signer,
        cNonce: newNonce(), // drafts before 15 read c_nonce from here instead of the nonce endpoint
        cNonceExpiresIn: NONCE_TTL_S,
      });
    },

    /* POST /nonce: fresh c_nonce for the key proof */
    nonce() {
      return issuer.createNonceResponse({ cNonce: newNonce(), cNonceExpiresIn: NONCE_TTL_S });
    },

    /* POST /credential: verify the access token and the wallet's key proof, then issue the SD-JWT VC bound to that key */
    async credential(req, url, body) {
      const { tokenPayload } = await resourceServer.verifyResourceRequest({
        request: requestLike(req, url), resourceServer: publicUrl, authorizationServers: [authorizationServerMetadata],
      });
      const offer = offers.get(tokenPayload.sub);
      if (!offer || offer.status !== "token_issued") throw Object.assign(new Error("invalid_token: 這個 access token 已領過憑證"), { status: 401 });
      const credentialRequest = issuer.parseCredentialRequest({ issuerMetadata, credentialRequest: body });
      const proofJwts = credentialRequest.proofs?.jwt ?? [];
      if (!proofJwts.length) throw Object.assign(new Error("invalid_proof: 缺少錢包金鑰證明（jwt proof）"), { status: 400 });

      const credentials = [];
      for (const jwt of proofJwts) {
        const nonce = JSON.parse(Buffer.from(jwt.split(".")[1], "base64url")).nonce;
        const expiresAt = nonces.get(nonce);
        if (!expiresAt) throw Object.assign(new Error("invalid_nonce: c_nonce 無效或已用過"), { status: 400 });
        const { signer: holder } = await issuer.verifyCredentialRequestJwtProof({ issuerMetadata, jwt, expectedNonce: nonce, nonceExpiresAt: new Date(expiresAt) });
        nonces.delete(nonce);
        const now = Math.floor(Date.now() / 1000);
        offer.statusIdx ??= statusList.allocate();
        const credential = await sdjwt.issue(
          { iss: issuerId, iat: now, vct, cnf: { jwk: holder.publicJwk }, status: { status_list: { idx: offer.statusIdx, uri: statusList.uri } }, ...offer.claims },
          { _sd: Object.keys(offer.claims) },
          { header: { kid: serverKey.kid, x5c: [serverKey.certDerB64] } },
        );
        credentials.push({ credential });
      }
      offer.status = "issued";
      offer.credential = credentials[0].credential;
      const { credentialResponse } = await issuer.createCredentialResponse({ credentialRequest, credentials, cNonce: newNonce(), cNonceExpiresInSeconds: NONCE_TTL_S });
      return credentialResponse;
    },
  };
}
