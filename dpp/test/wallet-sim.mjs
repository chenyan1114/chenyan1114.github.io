/* Simulated EUDI wallet built from the OpenWallet Foundation libraries (@openid4vc/* clients + @sd-jwt).
   Used by test/eudi-test.mjs, and runnable by hand to try the demo page without a phone:
     node test/wallet-sim.mjs "<openid-credential-offer://…>" "<openid4vp://…>" */
import { createHash, randomBytes } from "node:crypto";
import "reflect-metadata";
import * as x509 from "@peculiar/x509";
import { generateKeyPair, exportJWK, SignJWT, jwtVerify, importJWK, importX509 } from "jose";
import { Openid4vciClient } from "@openid4vc/openid4vci";
import { Openid4vpClient } from "@openid4vc/openid4vp";
import { clientAuthenticationAnonymous } from "@openid4vc/oauth2";
import { setGlobalConfig } from "@openid4vc/utils";
import { SDJwtVcInstance } from "@sd-jwt/sd-jwt-vc";
import { digest, generateSalt } from "@sd-jwt/crypto-nodejs";

const pem = (derB64) => `-----BEGIN CERTIFICATE-----\n${derB64.match(/.{1,64}/g).join("\n")}\n-----END CERTIFICATE-----`;

export async function createWallet() {
  const holder = await generateKeyPair("ES256", { extractable: true });
  const holderJwk = await exportJWK(holder.publicKey);
  const walletCallbacks = {
    hash: (data, alg) => new Uint8Array(createHash(alg.replace("-", "").toLowerCase()).update(data).digest()),
    generateRandom: (n) => new Uint8Array(randomBytes(n)),
    signJwt: async (signer, { header, payload }) => ({
      jwt: await new SignJWT(payload).setProtectedHeader({ ...header, alg: "ES256" }).sign(holder.privateKey),
      signerJwk: holderJwk,
    }),
    verifyJwt: async (signer, { compact }) => {
      try {
        const key = signer.method === "x5c" ? await importX509(pem(signer.x5c[0]), signer.alg) : await importJWK(signer.publicJwk, signer.alg);
        await jwtVerify(compact, key);
        return { verified: true, signerJwk: signer.method === "x5c" ? await exportJWK(key) : signer.publicJwk };
      } catch {
        return { verified: false };
      }
    },
    // Real wallets also check the certificate chain against a trust list; the demo certificate is self-signed
    getX509CertificateMetadata: (cert) => {
      const san = new x509.X509Certificate(cert).getExtension(x509.SubjectAlternativeNameExtension);
      return {
        sanDnsNames: san?.names.items.filter((n) => n.type === "dns").map((n) => n.value) ?? [],
        sanUriNames: san?.names.items.filter((n) => n.type === "url").map((n) => n.value) ?? [],
      };
    },
    clientAuthentication: clientAuthenticationAnonymous(),
    decryptJwe: () => { throw new Error("unsupported"); },
  };
  const vci = new Openid4vciClient({ callbacks: walletCallbacks });
  const vp = new Openid4vpClient({ callbacks: walletCallbacks });
  const sdjwt = new SDJwtVcInstance({
    hasher: digest,
    saltGenerator: generateSalt,
    kbSignAlg: "ES256",
    kbSigner: async (data) => {
      const [h, p] = data.split(".");
      const jwt = await new SignJWT(JSON.parse(Buffer.from(p, "base64url"))).setProtectedHeader(JSON.parse(Buffer.from(h, "base64url"))).sign(holder.privateKey);
      return jwt.split(".")[2];
    },
  });

  /* Wallet receives an openid-credential-offer:// link and picks up the credential */
  async function receiveCredential(offerUrl) {
    const credentialOffer = await vci.resolveCredentialOffer(offerUrl);
    const issuerMetadata = await vci.resolveIssuerMetadata(credentialOffer.credential_issuer);
    const credentialConfigurationId = credentialOffer.credential_configuration_ids[0];
    const { accessTokenResponse } = await vci.retrievePreAuthorizedCodeAccessTokenFromOffer({ credentialOffer, issuerMetadata });
    const { c_nonce } = await vci.requestNonce({ issuerMetadata });
    const { jwt } = await vci.createCredentialRequestJwtProof({
      issuerMetadata, credentialConfigurationId, nonce: c_nonce,
      signer: { method: "jwk", publicJwk: holderJwk, alg: "ES256" },
    });
    const { credentialResponse } = await vci.retrieveCredentials({
      issuerMetadata, credentialConfigurationId, accessToken: accessTokenResponse.access_token, proofs: { jwt: [jwt] },
    });
    return credentialResponse.credentials[0].credential;
  }

  /* Wallet scans an openid4vp:// request and builds the response; `tamper` lets a test lie about aud/nonce */
  async function buildResponse(requestUrl, credential, tamper = {}) {
    const parsed = vp.parseOpenid4vpAuthorizationRequest({ authorizationRequest: requestUrl });
    const resolved = await vp.resolveOpenId4vpAuthorizationRequest({ authorizationRequestPayload: parsed.params, responseMode: { type: "direct_post" } });
    const request = resolved.authorizationRequestPayload;
    const query = request.dcql_query.credentials[0];
    const frame = Object.fromEntries(query.claims.map((c) => [c.path[0], true])); // disclose only what was asked
    const presentation = await sdjwt.present(credential, frame, {
      kb: { payload: { iat: Math.floor(Date.now() / 1000), aud: tamper.aud ?? request.client_id, nonce: tamper.nonce ?? request.nonce } },
    });
    const { authorizationResponsePayload } = await vp.createOpenid4vpAuthorizationResponse({
      authorizationRequestPayload: request,
      authorizationResponsePayload: { vp_token: { [query.id]: [presentation] } },
    });
    return { request, resolved, authorizationResponsePayload };
  }
  const submit = (request, payload) => fetch(request.response_uri, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(Object.fromEntries(Object.entries(payload).map(([k, v]) => [k, typeof v === "string" ? v : JSON.stringify(v)]))),
  });

  return { holderJwk, sdjwt, receiveCredential, buildResponse, submit };
}

if (process.argv[1]?.endsWith("wallet-sim.mjs")) {
  const [offer, request] = process.argv.slice(2);
  if (decodeURIComponent(offer).includes("http://localhost")) setGlobalConfig({ allowInsecureUrls: true }); // local backend only
  const wallet = await createWallet();
  const credential = await wallet.receiveCredential(offer);
  console.log("領到 SD-JWT VC：", credential.slice(0, 60) + "…");
  if (request) {
    const r = await wallet.buildResponse(request, credential);
    const res = await wallet.submit(r.request, r.authorizationResponsePayload);
    console.log("出示給", r.request.client_id, "→ HTTP", res.status);
  }
}
