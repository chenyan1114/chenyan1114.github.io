/* Start the EUDI wallet bridge.
     npm run server                                          → http://localhost:3000 (local testing only)
     npm run server -- --public-url https://xxx.trycloudflare.com   → the HTTPS URL a phone wallet can reach
   The public URL must be the address the wallet uses: it becomes the credential issuer identifier and the
   verifier's client_id host, so restart with the new URL whenever the tunnel URL changes. */
import http from "node:http";
import { createApp } from "./app.mjs";

const arg = (name) => { const i = process.argv.indexOf(name); return i > 0 ? process.argv[i + 1] : undefined; };
const port = Number(arg("--port") ?? process.env.PORT ?? 3000);
const publicUrl = arg("--public-url") ?? process.env.PUBLIC_URL ?? `http://localhost:${port}`;
const issuerId = arg("--issuer-id") ?? process.env.ISSUER_ID; // e.g. https://chenyan1114.github.io

const app = await createApp({ publicUrl, issuerId });
// One line per request, so a wallet's behaviour (which endpoints it calls, what fails) is visible in the console
const logged = (req, res) => {
  res.on("finish", () => console.log(`${new Date().toISOString().slice(11, 19)} ${req.method} ${req.url.split("?")[0]} → ${res.statusCode} ${req.headers["user-agent"]?.slice(0, 40) ?? ""}`));
  return app.handler(req, res);
};
http.createServer(logged).listen(port, () => {
  console.log(`EUDI wallet bridge listening on http://localhost:${port}`);
  console.log(`Public URL (credential issuer / verifier): ${app.publicUrl}`);
  console.log(`Credential issuer (iss): ${app.issuerId}`);
  if (app.issuerId !== app.publicUrl) console.log(`Publish ${app.publicUrl}/.well-known/jwt-vc-issuer at ${app.issuerId}/.well-known/jwt-vc-issuer`);
  console.log(`Demo page: ${app.publicUrl}/`);
  if (!app.publicUrl.startsWith("https://")) console.log("Note: phone wallets need HTTPS; start a tunnel and pass --public-url.");
});
