/* Narrated demo of the status management and anchoring API: every step prints the HTTP request and the response.
     npm run demo:status-chain                       → the real backend code on a temporary data directory, chain = in-memory EAS
     npm run demo:status-chain -- --mock             → the offline mock (handoff/status-chain/mock-server.mjs)
     npm run demo:status-chain -- --url http://localhost:4000
                                                     → a running backend (npm run platform-server); real Sepolia, so anchoring
                                                       needs the server account funded (GET /api/v1/chain/account)
   Add --step to wait for Enter before each step. API keys are read from the data directory and never printed. */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import http from "node:http";
import readline from "node:readline/promises";
import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const argv = process.argv.slice(2);
const arg = (n) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : undefined; };
const STEP = argv.includes("--step");
const c = { dim: (s) => `\x1b[2m${s}\x1b[0m`, bold: (s) => `\x1b[1m${s}\x1b[0m`, cyan: (s) => `\x1b[36m${s}\x1b[0m`, green: (s) => `\x1b[32m${s}\x1b[0m`, red: (s) => `\x1b[31m${s}\x1b[0m`, yellow: (s) => `\x1b[33m${s}\x1b[0m` };
const rl = STEP ? readline.createInterface({ input: process.stdin, output: process.stdout }) : null;

/* ---------- where to run ---------- */
let base, tokens, cleanup = async () => {}, mode;
if (argv.includes("--mock")) {
  mode = "模擬伺服器（沒有簽章、沒有鏈）";
  const { createMockServer } = await import("../handoff/status-chain/mock-server.mjs");
  const server = createMockServer();
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  base = `http://127.0.0.1:${server.address().port}`;
  tokens = { issuer: "mock-tenant-a", holder: "mock-tenant-b" };
  cleanup = async () => server.close();
} else if (arg("--url")) {
  mode = `執行中的平台後端 ${arg("--url")}（真的 Sepolia）`;
  base = arg("--url").replace(/\/+$/, "");
  const keys = JSON.parse(fs.readFileSync(path.resolve(arg("--data") ?? path.join(ROOT, "data", "platform"), "api-keys.local.json"), "utf8"));
  tokens = { issuer: keys.tqv, holder: keys.fantech };
} else {
  mode = "平台後端的程式（暫存資料目錄），鏈＝記憶體裡的 EAS";
  const { ethers } = await import("ethers");
  const { createPlatformApi } = await import("../server/platform/api.mjs");
  const { createFakeEas } = await import("../test/fake-eas.js");
  const fake = createFakeEas(ethers);
  const results = new Map();
  const senderFor = (wallet) => ({
    address: wallet.address,
    balance: async () => 10n ** 18n,
    async send(method, args) { const r = await fake.send({ address: wallet.address }, method, args); results.set(r.hash, r); return { hash: r.hash }; },
    async receipt(hash) { await new Promise((ok) => setTimeout(ok, 1500)); const r = results.get(hash); return { hash, block: r.block, uids: r.uids ?? [r.uid] }; }, // ~ a block
  });
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "dpp-demo-"));
  console.log(c.dim("啟動平台後端（建立示範租戶）…"));
  const server = http.createServer();
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const app = await createPlatformApi({ publicUrl: `http://localhost:${server.address().port}`, dataDir, backupEveryMs: 0, chain: { senderFor, retryDelayMs: 200 } });
  app.P.EAS.reader = () => fake.reader;
  server.on("request", app.handler);
  base = `http://127.0.0.1:${server.address().port}`;
  tokens = { issuer: app.freshKeys.tqv, holder: app.freshKeys.fantech };
  cleanup = async () => { server.close(); fs.rmSync(dataDir, { recursive: true, force: true }); };
}

/* ---------- printing ---------- */
let n = 0;
async function step(title, explain) {
  console.log(`\n${c.bold(c.cyan(`── ${++n}. ${title}`))}`);
  if (explain) console.log(c.dim("   " + explain));
  if (rl) await rl.question(c.dim("   （按 Enter 繼續）"));
}
const short = (v) => JSON.stringify(v, (k, x) => (typeof x === "string" && x.length > 72 ? x.slice(0, 40) + "…" + x.slice(-12) : x), 2);
async function call(method, p, { who = "issuer", body, key, show = (b) => b, showBody = (b) => b } = {}) {
  const headers = { Authorization: "Bearer " + tokens[who], ...(body && { "Content-Type": "application/json" }), ...(key && { "Idempotency-Key": key }) };
  console.log(`   ${c.yellow("→")} ${method} ${p}   ${c.dim(`[${who === "issuer" ? "發證者" : "持有人"}]`)}${key ? c.dim(`  Idempotency-Key: ${key.slice(0, 8)}…`) : ""}`);
  if (body) console.log(c.dim(short(showBody(body)).replace(/^/gm, "     ")));
  const res = await fetch(base + p, { method, headers, body: body && JSON.stringify(body) });
  const data = await res.json().catch(() => null);
  const replay = res.headers.get("idempotent-replayed") ? c.yellow("  Idempotent-Replayed: true") : "";
  console.log(`   ${c.yellow("←")} ${(res.ok ? c.green : c.red)(String(res.status))}${replay}`);
  console.log(short(res.ok ? show(data) : data).replace(/^/gm, "     "));
  return { status: res.status, body: data };
}
const pick = (o, ...ks) => Object.fromEntries(ks.filter((k) => k in o).map((k) => [k, o[k]]));
const statusShow = (b) => ({ ...pick(b, "credential_id", "previous_state", "state", "method"), entries: b.entries?.map((e) => ({ purpose: e.purpose, set: e.set, anchor: e.anchor.state })), ...(b.anchor !== undefined && { anchor: b.anchor && (b.anchor.id ? pick(b.anchor, "id", "state") : b.anchor) }) });
const jobShow = (j) => pick(j, "id", "kind", "state", "lists", "tx_hash", "block", "attestation_uids", "error", "note");

/* ---------- the story ---------- */
console.log(c.bold(`\n狀態管理與上鏈 API 示範：${mode}`));
try {
  await step("平台的上鏈帳戶", "交易由平台自己的帳戶送，呼叫的人不需要錢包。");
  const acct = (await call("GET", "/api/v1/chain/account", { show: (b) => pick(b, "address", "network", "balance_wei", "usable", "problem") })).body;

  let cred;
  if (!argv.includes("--mock")) {
    await step("驗證機構簽發一張新的 ISO 證書給品牌商", "每次示範用一張新證書，因為撤銷是不可逆的。");
    cred = (await call("POST", "/api/v1/credentials/iso", { body: { holder: "fantech", standard: "ISO 9001:2015", number: "DEMO-" + Date.now().toString(36).toUpperCase(), scope: "示範用", validUntil: "2028-12-31" },
      show: (b) => pick(b, "id", "type", "issuer") })).body.id;
  } else {
    await step("列出發證者的憑證", "模擬伺服器裡已經有三張。");
    cred = (await call("GET", "/api/v1/credentials", { show: (b) => b.map((x) => pick(x, "id", "status", "issued")) })).body.find((x) => x.issued && x.status === "active").id;
  }

  await step("查這張憑證的狀態", "兩個狀態位元（撤銷、暫停）在不同的狀態清單裡；anchor 表示清單目前的版本有沒有上鏈。");
  await call("GET", "/api/v1/credentials/status?credential_id=" + encodeURIComponent(cred), { show: statusShow });

  await step("沒有 Idempotency-Key 就修改狀態", "寫入的 API 一定要帶 key，伺服器才分得出「重送」和「新的操作」。");
  await call("POST", "/api/v1/credentials/transition", { body: { credential_id: cred, action: "suspend" } });

  const k1 = randomUUID();
  await step("暫停", "伺服器設暫停位元，用發證者的金鑰重簽暫停清單，再公開新版本。");
  await call("POST", "/api/v1/credentials/transition", { key: k1, body: { credential_id: cred, action: "suspend" }, show: statusShow });

  await step("假裝網路斷了，用同一把 key 重送", "回傳的是第一次的結果，伺服器沒有再做一次。");
  await call("POST", "/api/v1/credentials/transition", { key: k1, body: { credential_id: cred, action: "suspend" }, show: statusShow });

  await step("同一把 key 拿去做別的事", "key 和內容綁在一起，換內容會被拒絕。");
  await call("POST", "/api/v1/credentials/transition", { key: k1, body: { credential_id: cred, action: "revoke" } });

  await step("持有人想自己恢復", "只有發證者能改狀態。");
  await call("POST", "/api/v1/credentials/transition", { who: "holder", key: randomUUID(), body: { credential_id: cred, action: "reinstate" } });

  await step("發證者恢復");
  await call("POST", "/api/v1/credentials/transition", { key: randomUUID(), body: { credential_id: cred, action: "reinstate" }, show: statusShow });

  await step("撤銷，並要求上鏈", "撤銷立刻生效；上鏈是另外排的工作，回應裡先拿到工作編號。");
  const rev = (await call("POST", "/api/v1/credentials/transition", { key: randomUUID(), body: { credential_id: cred, action: "revoke", anchor: true }, show: statusShow })).body;

  if (rev.anchor?.id) {
    await step("查上鏈工作的進度", "queued → submitted（有交易雜湊）→ confirmed（平台到鏈上讀回並核對後才算完成）。");
    let last = null, job;
    for (let i = 0; i < 120; i++) {
      job = (await fetch(`${base}/api/v1/chain/anchors/${rev.anchor.id}`, { headers: { Authorization: "Bearer " + tokens.issuer } }).then((r) => r.json()));
      if (job.state !== last) { console.log(`   ${c.yellow("←")} ${job.state === "failed" ? c.red(job.state) : c.green(job.state)}${job.tx_hash ? c.dim("  tx " + job.tx_hash.slice(0, 18) + "…") : ""}`); last = job.state; }
      if (job.state === "confirmed" || job.state === "failed") break;
      await new Promise((ok) => setTimeout(ok, 500));
    }
    console.log(short(jobShow(job)).replace(/^/gm, "     "));
    await step("再查一次狀態", "撤銷清單的最新版本已經上鏈（anchor: current）。");
    await call("GET", "/api/v1/credentials/status?credential_id=" + encodeURIComponent(cred), { show: statusShow });
  } else {
    console.log(c.yellow(`   上鏈沒有排入：${rev.anchor?.error_description ?? "沒有回應"}${acct?.usable === false ? `（帳戶 ${acct.address} 需要 Sepolia 測試幣）` : ""}`));
  }

  await step("撤銷之後想恢復", "撤銷是不可逆的。");
  await call("POST", "/api/v1/credentials/transition", { key: randomUUID(), body: { credential_id: cred, action: "reinstate" } });

  if (!argv.includes("--mock")) {
    await step("任何人驗證這張憑證", "驗證者先確認拿到的狀態清單就是鏈上錨定的最新版本，才相信裡面的位元。");
    // The holder has the full credential in its wallet (the console snapshot); verification itself is public
    const full = await fetch(`${base}/api/v1/console/state`, { headers: { Authorization: "Bearer " + tokens.holder } }).then((r) => r.json());
    await call("POST", "/api/v1/verify", { who: "holder", body: { credential: full.state.credentials[cred].vc },
      showBody: (b) => ({ credential: `（持有人錢包裡的整張 VC：${b.credential.id}，credentialStatus 指向 2 份狀態清單）` }), show: (b) => ({ verdict: b.verdict, checks: b.checks.map((x) => `${x.status === "pass" ? "✓" : x.status === "fail" ? "✗" : "⚠"} ${x.label}：${x.detail}`) }) });
  }
  console.log(c.bold("\n示範結束。"));
} finally {
  rl?.close();
  await cleanup();
}
