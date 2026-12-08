/* Start the DPP platform backend.
     npm run platform-server                                   → http://localhost:4000, data in ./data/platform
     npm run platform-server -- --port 4000 --public-url https://xxx.trycloudflare.com --data ./data/platform
     npm run platform-server -- --chain-rpc https://…                   → Sepolia RPC for the server's anchoring account
   The public URL is what label QR codes point at (/01/<GTIN>/21/<serial>), so a phone can scan them once the
   server is reachable over HTTPS. On first start every tenant gets an admin account and an API key; their plain
   passwords and keys go to <data>/demo-users.local.json and api-keys.local.json (or pass --demo-password <pw>
   to give the demo admins a password you choose). The console is at <public URL>/platform/. */
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createPlatformApi } from "./api.mjs";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const arg = (name) => { const i = process.argv.indexOf(name); return i > 0 ? process.argv[i + 1] : undefined; };
const port = Number(arg("--port") ?? process.env.PORT ?? 4000);
const givenUrl = arg("--public-url") ?? process.env.PUBLIC_URL;
const publicUrl = givenUrl ?? `http://localhost:${port}`;
// Password-less account switching only for a purely local demo: off as soon as a public URL is given
const demoSwitch = !givenUrl && !process.argv.includes("--no-demo-switch");
const dataDir = path.resolve(arg("--data") ?? process.env.DPP_DATA_DIR ?? path.join(ROOT, "data", "platform"));
const demoPassword = arg("--demo-password") ?? process.env.DPP_DEMO_PASSWORD;
// Sepolia RPC for the server's anchoring transactions (default: the same Tenderly gateway the pages use)
const chainRpc = arg("--chain-rpc") ?? process.env.DPP_CHAIN_RPC;

console.log("Starting the DPP platform backend…");
const app = await createPlatformApi({ publicUrl, dataDir, demoPassword, demoSwitch, chain: { rpcUrl: chainRpc }, onProgress: (m) => console.log("  seed:", m) });
const logged = (req, res) => {
  res.on("finish", () => console.log(`${new Date().toISOString().slice(11, 19)} ${req.method} ${req.url.split("?")[0]} → ${res.statusCode}`));
  return app.handler(req, res);
};
http.createServer(logged).listen(port, () => {
  console.log(`DPP platform API on http://localhost:${port} (public URL ${app.publicUrl})`);
  console.log(`Data: ${dataDir}`);
  if (Object.keys(app.freshUsers).length) console.log(`New admin accounts ${Object.keys(app.freshUsers).join(", ")} → passwords in ${path.join(dataDir, "demo-users.local.json")}`);
  if (Object.keys(app.freshKeys).length) console.log(`New tenant API keys for ${Object.keys(app.freshKeys).join(", ")} → ${path.join(dataDir, "api-keys.local.json")}`);
  console.log(`Console: ${app.publicUrl}/platform/`);
  console.log(app.demoSwitch ? "Demo account switching: on (only for requests to localhost / 127.0.0.1 without proxy headers)"
    : "Demo account switching: off");
  console.log(`API description: ${app.publicUrl}/api/v1/openapi.json`);
  console.log(`Anchoring account (Sepolia): ${app.relayer.address} → fund it with test ETH to use /api/v1/chain/anchors; key in ${path.join(dataDir, "chain-key.json")}`);
});
