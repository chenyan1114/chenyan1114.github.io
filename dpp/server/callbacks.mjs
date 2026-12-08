/* Crypto callbacks required by the @openid4vc/* protocol libraries, implemented with node:crypto and jose */
import { createHash, randomBytes } from "node:crypto";
import { SignJWT, jwtVerify, importJWK, importX509, exportJWK } from "jose";
import { clientAuthenticationAnonymous } from "@openid4vc/oauth2";

const pem = (derB64) => `-----BEGIN CERTIFICATE-----\n${derB64.match(/.{1,64}/g).join("\n")}\n-----END CERTIFICATE-----`;

export function makeCallbacks(serverKey) {
  return {
    hash: (data, alg) => new Uint8Array(createHash(alg.replace("-", "").toLowerCase()).update(data).digest()),
    generateRandom: (byteLength) => new Uint8Array(randomBytes(byteLength)),

    // This server only ever signs with its own key (as a bare JWK or via its x5c certificate)
    signJwt: async (signer, { header, payload }) => {
      const jwt = await new SignJWT(payload).setProtectedHeader({ ...header, alg: "ES256" }).sign(serverKey.privateKey);
      return { jwt, signerJwk: serverKey.publicJwk };
    },

    verifyJwt: async (signer, { compact }) => {
      let key, jwk;
      try {
        if (signer.method === "jwk") {
          jwk = signer.publicJwk;
          key = await importJWK(jwk, signer.alg);
        } else if (signer.method === "x5c") {
          key = await importX509(pem(signer.x5c[0]), signer.alg);
          jwk = await exportJWK(key);
        } else {
          return { verified: false };
        }
        await jwtVerify(compact, key, { clockTolerance: 60 });
        return { verified: true, signerJwk: jwk };
      } catch {
        return { verified: false, signerJwk: jwk };
      }
    },

    // Access tokens are verified against this server's own key set
    getJwks: () => ({ keys: [serverKey.publicJwk] }),
    clientAuthentication: clientAuthenticationAnonymous(),
    encryptJwe: () => { throw new Error("JWE encryption is not supported"); },
    decryptJwe: () => { throw new Error("JWE decryption is not supported"); },
  };
}
