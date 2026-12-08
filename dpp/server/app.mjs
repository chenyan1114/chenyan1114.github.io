/* HTTP routes for the EUDI wallet bridge: OpenID4VCI issuer + OpenID4VP verifier + JSON API for the demo page.
   Also serves the demo page itself (allowlisted files only), so one tunnel URL is enough for a phone. */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { setGlobalConfig } from "@openid4vc/utils";
import { loadServerKey } from "./keys.mjs";
import { makeCallbacks } from "./callbacks.mjs";
import { createIssuer } from "./issuer.mjs";
import { createVerifier, CLIENT_ID_PREFIXES } from "./verifier.mjs";
import { createStatusList } from "./status.mjs";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const STATIC = /^\/(index\.html|js\/[\w.-]+\.js|examples\/[\w.-]+\.json|img\/[\w.-]+\.png)$/; // never keys/, server/, docs/ …
const TYPES = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".json": "application/json", ".png": "image/png" };
export const VCT = "https://chenyan1114.github.io/dpp/vct/iso-certificate";

/* issuerId: the `iss` of issued credentials. Defaults to publicUrl; set it to your own domain
   (e.g. https://chenyan1114.github.io) and publish that domain's /.well-known/jwt-vc-issuer */
export async function createApp({ publicUrl, issuerId = publicUrl, keyDir = path.join(ROOT, "server", "keys"), requestTtlMs }) {
  publicUrl = publicUrl.replace(/\/+$/, "");
  issuerId = issuerId.replace(/\/+$/, "");
  // The protocol libraries insist on https; allow plain http only for local testing on localhost
  const { hostname, protocol } = new URL(publicUrl);
  if (protocol === "http:") {
    if (!["localhost", "127.0.0.1"].includes(hostname)) throw new Error("public URL must be https (only localhost may use http)");
    setGlobalConfig({ allowInsecureUrls: true });
  }
  const serverKey = await loadServerKey(keyDir, [hostname, new URL(issuerId).hostname]);
  const callbacks = makeCallbacks(serverKey);
  const statusList = createStatusList({ publicUrl, issuerId, serverKey, keyDir });
  const issuer = createIssuer({ publicUrl, issuerId, serverKey, callbacks, vct: VCT, statusList });
  const verifier = createVerifier({ publicUrl, issuerId, serverKey, callbacks, vct: VCT, statusList, requestTtlMs });

  const send = (res, status, body, type = "application/json") => {
    res.writeHead(status, { "Content-Type": type, "Access-Control-Allow-Origin": "*", "Cache-Control": "no-store" });
    res.end(typeof body === "string" || Buffer.isBuffer(body) ? body : JSON.stringify(body));
  };
  const readBody = (req) => new Promise((resolve, reject) => {
    let data = "";
    req.on("data", (c) => { data += c; if (data.length > 1e6) reject(new Error("body too large")); });
    req.on("end", () => {
      const type = req.headers["content-type"] ?? "";
      try {
        if (!data) resolve({});
        else if (type.includes("application/json")) resolve(JSON.parse(data));
        else resolve(Object.fromEntries(new URLSearchParams(data))); // application/x-www-form-urlencoded
      } catch (e) { reject(e); }
    });
  });

  async function handle(req, res) {
    const url = new URL(req.url, publicUrl);
    const p = url.pathname;
    const fullUrl = publicUrl + req.url;
    if (req.method === "OPTIONS") {
      res.writeHead(204, { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "GET, POST", "Access-Control-Allow-Headers": "Content-Type, Authorization, DPoP" });
      return res.end();
    }

    // --- metadata (wallet) ---
    if (req.method === "GET" && issuer.metadataRoutes[p]) return send(res, 200, issuer.metadataRoutes[p]());

    // --- Token Status List (wallets and verifiers) ---
    if (req.method === "GET" && p === new URL(statusList.uri).pathname) return send(res, 200, await statusList.token(), "application/statuslist+jwt");

    // --- OpenID4VCI (wallet) ---
    if (req.method === "POST" && p === "/token") return send(res, 200, await issuer.token(req, fullUrl, await readBody(req)));
    if (req.method === "POST" && p === "/nonce") return send(res, 200, issuer.nonce());
    if (req.method === "POST" && p === "/credential") return send(res, 200, await issuer.credential(req, fullUrl, await readBody(req)));

    const offerRef = /^\/credential-offer\/([\w-]+)$/.exec(p);
    if (req.method === "GET" && offerRef) {
      const offer = await issuer.offerByReference(offerRef[1]);
      return offer ? send(res, 200, offer) : send(res, 404, { error: "not_found" });
    }

    // --- OpenID4VP (wallet) ---
    const sharedMatch = /^\/vp\/shared\/([\w-]+)$/.exec(p);
    if (sharedMatch && (req.method === "GET" || req.method === "POST")) {
      const jwt = await verifier.sharedRequestObject(sharedMatch[1]);
      return jwt ? send(res, 200, jwt, "application/oauth-authz-req+jwt") : send(res, 404, { error: "not_found" });
    }
    const jarMatch = /^\/vp\/request\/([\w-]+)$/.exec(p);
    if (jarMatch && (req.method === "GET" || req.method === "POST")) {
      const jwt = verifier.requestObject(jarMatch[1]);
      return jwt ? send(res, 200, jwt, "application/oauth-authz-req+jwt") : send(res, 404, { error: "not_found" });
    }
    if (req.method === "POST" && p === "/vp/response") return send(res, 200, await verifier.receiveResponse(await readBody(req)));

    // --- JSON API (demo page) ---
    if (req.method === "GET" && p === "/api/info") return send(res, 200, { publicUrl, issuerId, vct: VCT, clientIdPrefixes: CLIENT_ID_PREFIXES });
    if (req.method === "POST" && p === "/api/offers") return send(res, 200, await issuer.createOffer(await readBody(req)));
    const offerMatch = /^\/api\/offers\/([\w-]+)$/.exec(p);
    if (req.method === "GET" && offerMatch) return send(res, 200, issuer.offerStatus(offerMatch[1]) ?? { status: "unknown" });
    const statusMatch = /^\/api\/status\/([\w-]+)$/.exec(p);
    if (req.method === "POST" && statusMatch) return send(res, 200, issuer.setCredentialStatus(statusMatch[1], (await readBody(req)).status));
    if (req.method === "POST" && p === "/api/presentations") return send(res, 200, await verifier.createRequest(await readBody(req)));
    // Shared QR codes (everyone can scan) and their live results
    if (req.method === "POST" && p === "/api/shared") {
      const body = await readBody(req);
      return send(res, 200, { offer: issuer.createSharedOffer(body), request: await verifier.createSharedRequest(body) });
    }
    if (req.method === "GET" && p === "/api/feed") return send(res, 200, { issued: issuer.feed(), presented: verifier.feed() });
    const presMatch = /^\/api\/presentations\/([\w-]+)$/.exec(p);
    if (req.method === "GET" && presMatch) return send(res, 200, verifier.status(presMatch[1]) ?? { status: "unknown" });

    // --- demo page (allowlisted static files) ---
    if (req.method === "GET") {
      const file = p === "/" ? "/index.html" : p;
      if (STATIC.test(file)) {
        return send(res, 200, fs.readFileSync(path.join(ROOT, file)), TYPES[path.extname(file)]);
      }
    }
    send(res, 404, { error: "not_found" });
  }

  return {
    publicUrl,
    issuerId,
    statusList,
    issuer,
    verifier,
    async handler(req, res) {
      try {
        await handle(req, res);
      } catch (e) {
        const status = e.status ?? (e.name?.includes("Oauth2") ? 400 : 500);
        if (status >= 500) console.error(e);
        else console.log("  ↳", String(e.message ?? e).slice(0, 300));
        send(res, status, { error: String(e.message ?? e).split(":")[0] || "server_error", error_description: String(e.message ?? e) });
      }
    },
  };
}
