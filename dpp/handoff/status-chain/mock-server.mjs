/* Offline mock of the status management and anchoring API (openapi.json), for building a frontend without the
   platform backend: mock-api.mjs behind a loopback HTTP server. SIMULATION ONLY: no signatures, no blockchain.
   Run: node handoff/status-chain/mock-server.mjs [--port 8790]   (binds 127.0.0.1 only)
   Tokens (Authorization: Bearer …): mock-tenant-a (issuer), mock-tenant-b (holder), mock-operator (platform operator).
   Never send a real API key here. No dependencies: Node 20+. */
import http from "node:http";
import { fileURLToPath } from "node:url";
import { createMockApi } from "./mock-api.mjs";

const DEV_ORIGIN = /^http:\/\/(localhost|127\.0\.0\.1)(:\d{1,5})?$/;

export function createMockServer(opts) {
  const api = createMockApi(opts);
  return http.createServer(async (req, res) => {
    const origin = req.headers.origin;
    const cors = DEV_ORIGIN.test(origin ?? "") ? { "Access-Control-Allow-Origin": origin, Vary: "Origin", "Access-Control-Expose-Headers": "Retry-After, Idempotent-Replayed" } : {};
    const send = (status, body, extra = {}) => {
      res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "X-DPP-Mock": "true", ...cors, ...extra });
      res.end(JSON.stringify(body));
    };
    if (req.method === "OPTIONS") {
      if (!cors["Access-Control-Allow-Origin"]) return send(403, { error: "forbidden", error_description: "Mock CORS 只允許 http://localhost 或 127.0.0.1" });
      res.writeHead(204, { ...cors, "Access-Control-Allow-Methods": "GET, POST", "Access-Control-Allow-Headers": "Authorization, Content-Type, Idempotency-Key" });
      return res.end();
    }
    let body = "";
    for await (const chunk of req) body += chunk;
    const r = await api.handle({ method: req.method, url: req.url, headers: req.headers, body: body || null });
    send(r.status, r.body, r.headers);
  });
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const i = process.argv.indexOf("--port");
  const port = Number(i > 0 ? process.argv[i + 1] : 8790);
  createMockServer().listen(port, "127.0.0.1", () => console.log(`SIMULATED ONLY: http://127.0.0.1:${port} (no signing, no chain). Tokens: mock-tenant-a, mock-tenant-b, mock-operator`));
}
