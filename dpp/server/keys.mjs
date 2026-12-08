/* The server's signing key (ES256 / P-256) and a self-signed X.509 certificate whose SANs are the public host
   and, when credentials name a different issuer domain, that domain too.
   The same key signs SD-JWT VCs and access tokens (issuer) and request objects (verifier, x509_san_dns).
   Stored in server/keys/ (gitignored); a new certificate is made when the hosts change. */
import fs from "node:fs";
import path from "node:path";
import { webcrypto } from "node:crypto";
import "reflect-metadata"; // required by @peculiar/x509
import * as x509 from "@peculiar/x509";
import { exportJWK, importJWK } from "jose";

x509.cryptoProvider.set(webcrypto);
const ALG = { name: "ECDSA", namedCurve: "P-256", hash: "SHA-256" };

export async function loadServerKey(dir, hosts) {
  const file = path.join(dir, "server-key.json");
  const host = [...new Set(hosts)].join(" ");
  let stored = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, "utf8")) : null;
  if (!stored || stored.host !== host) stored = await createServerKey(host, stored?.privateJwk);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(file, JSON.stringify(stored, null, 2));

  const privateKey = await importJWK(stored.privateJwk, "ES256");
  const { d, ...publicJwk } = stored.privateJwk;
  const kid = "server-key-1";
  return {
    privateKey,
    publicJwk: { ...publicJwk, kid, alg: "ES256", use: "sig" },
    kid,
    certDerB64: stored.certDerB64, // x5c[0]
    certPem: `-----BEGIN CERTIFICATE-----\n${stored.certDerB64.match(/.{1,64}/g).join("\n")}\n-----END CERTIFICATE-----`,
  };
}

/* Keep the existing key pair when only the host changed, so earlier credentials stay verifiable */
async function createServerKey(host, existingPrivateJwk) {
  let keys;
  if (existingPrivateJwk) {
    const { d, ...pub } = existingPrivateJwk;
    keys = {
      privateKey: await webcrypto.subtle.importKey("jwk", existingPrivateJwk, ALG, true, ["sign"]),
      publicKey: await webcrypto.subtle.importKey("jwk", pub, ALG, true, ["verify"]),
    };
  } else {
    keys = await webcrypto.subtle.generateKey(ALG, true, ["sign", "verify"]);
  }
  const now = Date.now();
  const cert = await x509.X509CertificateGenerator.createSelfSigned({
    serialNumber: now.toString(16),
    name: `CN=${host.split(" ")[0]}, O=DPP Demo`,
    notBefore: new Date(now - 60_000),
    notAfter: new Date(now + 365 * 24 * 3600 * 1000),
    signingAlgorithm: ALG,
    keys,
    extensions: [
      new x509.SubjectAlternativeNameExtension(host.split(" ").map((value) => ({ type: "dns", value }))),
      new x509.KeyUsagesExtension(x509.KeyUsageFlags.digitalSignature, true),
      new x509.BasicConstraintsExtension(false, undefined, true),
    ],
  });
  return {
    host,
    privateJwk: await exportJWK(keys.privateKey),
    certDerB64: Buffer.from(cert.rawData).toString("base64"),
  };
}
