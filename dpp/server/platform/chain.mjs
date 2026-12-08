/* Server-side anchoring on Sepolia: the platform's own Ethereum account sends the EAS transactions, so tenants and
   API clients never need MetaMask. This is the "keys stay on the server" pattern of a hosted API; the account's key is
   a local file in the data directory (gitignored), standing in for a KMS key (Cloud KMS signs secp256k1 too).

   A transaction takes seconds to minutes and can fail, so the API is asynchronous: a request creates a job and
   returns 202; one queue sends the jobs one after another (a single writer keeps the account's nonces in order):
     queued → submitted (tx hash known) → confirmed (receipt read, attestations checked and recorded) | failed
   After the receipt the platform reads its own attestations back from the chain and records them with the same
   checks as the MetaMask path (StatusLedger.accept / Anchor.accept): right schema, the platform's anchoring
   account, and a digest equal to a version it published. Verifiers never need this API: they read EAS directly.

   Two kinds of job:
     status-lists  every status list of the tenant (all lists for the platform operator) whose current version is not
                   anchored yet, in one multiAttest transaction;
     audit-head    the head of the audit hash chain (platform operator only);
     credential    one credential's lifecycle event on EAS (issued / suspended / reinstated / revoked), for a credential
                   whose credentialStatus is EasVcStatus2026 with this account as its recorder. The tenant binds the
                   platform account first (bindAccount: the account signs the consent, did.json publishes it as
                   DppLedgerAccount), so verifiers accept the platform's attestations for that issuer (custodial model).
   Jobs run strictly in order (one credential's issuance before its suspension), whatever their retries.
   Jobs survive restarts (chain-jobs.json): queued jobs are sent, submitted ones are waited for.
   A public RPC sometimes rate-limits or drops a request; such errors keep the job in its state and retry it later
   (RETRY_STEPS × retryDelayMs) instead of failing it, and the job's note says so. */
import fs from "node:fs";
import path from "node:path";
import { randomUUID } from "node:crypto";
import { ethers } from "ethers";

export const SEPOLIA = 11155111;
export const ANCHOR_KINDS = ["status-lists", "audit-head"]; // what POST /api/v1/chain/anchors takes; "credential" jobs come from issuance and transitions
export const CREDENTIAL_ACTIONS = ["issued", "suspended", "reinstated", "revoked"];
const err = (status, error, description, extra) => Object.assign(new Error(description), { status, error, ...extra });

/* RPC trouble that may pass (rate limit, timeout, dropped connection), as opposed to a refusal such as a revert */
const TRANSIENT_CODES = new Set(["TIMEOUT", "SERVER_ERROR", "NETWORK_ERROR", "ECONNRESET", "ETIMEDOUT", "ENOTFOUND", "EAI_AGAIN", "UND_ERR_CONNECT_TIMEOUT"]);
export const isTransient = (e) => TRANSIENT_CODES.has(e?.code) || TRANSIENT_CODES.has(e?.cause?.code) ||
  /exceeded maximum retry limit|too many requests|rate.?limit|429|timeout|timed out|fetch failed|socket hang up|missing response|bad gateway|service unavailable/i.test(`${e?.shortMessage ?? ""} ${e?.message ?? ""}`);
/* Waits before retry n (multiples of retryDelayMs): 3 s, 10 s, 30 s, 1 min, 2 min, 2 min with the default 3 s */
export const RETRY_STEPS = [1, 3, 10, 20, 40, 40];

/* The account's key: created on first start, kept in the data directory (never served, never committed) */
export function loadOrCreateKey(file) {
  if (fs.existsSync(file)) return new ethers.Wallet(JSON.parse(fs.readFileSync(file, "utf8")).privateKey);
  const w = ethers.Wallet.createRandom();
  fs.writeFileSync(file, JSON.stringify({
    note: "Anchoring account of the DPP platform backend (Sepolia). Private key: never publish or commit this file.",
    address: w.address, privateKey: w.privateKey,
  }, null, 2), { mode: 0o600 });
  return new ethers.Wallet(w.privateKey);
}

/* An RPC connection that reports refused calls (method names and HTTP status only) on the console: ethers retries a
   429 silently for about two minutes, so without this an operator only sees "exceeded maximum retry limit" */
function loggedRpc(url) {
  const req = new ethers.FetchRequest(url);
  const getUrl = ethers.FetchRequest.createGetUrlFunc();
  req.getUrlFunc = async (r, signal) => {
    const res = await getUrl(r, signal);
    if (res.statusCode >= 300) {
      let methods = "?";
      try { methods = [].concat(JSON.parse(Buffer.from(r.body ?? []).toString())).map((x) => x.method).join(","); } catch { /* not JSON */ }
      console.warn(`[chain] ${new URL(url).host} ${methods} → HTTP ${res.statusCode}${res.headers["retry-after"] ? ` (Retry-After ${res.headers["retry-after"]})` : ""}`);
    }
    return res;
  };
  return req;
}

/* Sends EAS transactions with ethers: the key signs locally, the RPC only relays */
export function ethersSender(wallet, { rpcUrl, confirmations = 1, eas }) {
  // No JSON-RPC batches: Tenderly's public gateway answers 429 "rate limit exceeded" to every batch that holds an
  // eth_sendRawTransaction (ethers batches it with eth_blockNumber), while the same call alone goes through
  const provider = new ethers.JsonRpcProvider(loggedRpc(rpcUrl), SEPOLIA, { staticNetwork: true, batchMaxCount: 1 });
  const signer = wallet.connect(provider);
  const contracts = { eas: new ethers.Contract(eas.address, eas.abi, signer), registry: new ethers.Contract(eas.schemaRegistry, eas.registryAbi, signer) };
  return {
    address: wallet.address,
    balance: () => provider.getBalance(wallet.address),
    async send(method, args) {
      const tx = await (method === "register" ? contracts.registry : contracts.eas)[method](...args);
      return { hash: tx.hash };
    },
    async receipt(hash) {
      const r = await provider.waitForTransaction(hash, confirmations, 10 * 60 * 1000);
      if (!r) throw new Error(`等不到交易確認：${hash}`);
      if (r.status !== 1) throw new Error(`交易失敗（reverted）：${hash}`);
      const uids = [];
      for (const log of r.logs) {
        for (const c of Object.values(contracts)) {
          try {
            const ev = c.interface.parseLog(log);
            if (ev?.name === "Attested" || ev?.name === "Registered") uids.push(ev.args.uid);
          } catch { /* another contract's log */ }
        }
      }
      return { hash, block: r.blockNumber, uids };
    },
  };
}

export function createChainRelayer({ dir, P, mutate, senderFor, rpcUrl, confirmations, dailyLimit = 100, retryDelayMs = 3000, now = () => new Date() }) {
  const wallet = loadOrCreateKey(path.join(dir, "chain-key.json"));
  const sender = senderFor ? senderFor(wallet) : ethersSender(wallet, { rpcUrl: rpcUrl ?? P.ETHR.defaultRpc, confirmations, eas: P.EAS });
  const jobsFile = path.join(dir, "chain-jobs.json");
  const jobs = fs.existsSync(jobsFile) ? JSON.parse(fs.readFileSync(jobsFile, "utf8")) : [];
  const S = () => P.Store.state;
  const save = () => {
    const tmp = `${jobsFile}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(jobs, null, 1));
    fs.renameSync(tmp, jobsFile);
  };
  const isRoot = (orgId) => S().orgs[orgId]?.kind === "root";
  const stamp = () => now().toISOString();

  async function pendingFor(orgId) {
    return (await P.StatusLedger.pending()).filter((p) => isRoot(orgId) || p.list.orgId === orgId);
  }
  function accountProblem() {
    const fixed = P.Anchor.account();
    return fixed && fixed.toLowerCase() !== wallet.address.toLowerCase()
      ? `平台的錨定帳戶已經固定為 ${fixed}（之前用 MetaMask 錨定過），伺服器帳戶 ${wallet.address} 寫的紀錄不會被採信` : null;
  }

  const view = (j) => ({
    id: j.id, kind: j.kind, state: j.state, tenant: j.orgId, created_at: j.createdAt, updated_at: j.updatedAt,
    chain_id: SEPOLIA, account: j.account,
    lists: j.lists ?? null, audit_seq: j.auditSeq ?? null,
    ...(j.kind === "credential" && { credential_id: j.credentialId, action: j.action }),
    schema_tx: j.schemaTx ?? null, tx_hash: j.tx ?? null, block: j.block ?? null, attestation_uids: j.uids ?? [],
    explorer: j.tx ? `https://sepolia.etherscan.io/tx/${j.tx}` : null,
    attestations: (j.uids ?? []).map((u) => `${P.EAS.explorer}/attestation/view/${u}`),
    note: j.note ?? null, error: j.error ?? null, attempts: j.attempts ?? 0,
    retry_at: j.retryAt ? new Date(j.retryAt).toISOString() : null,
  });

  /* Refusals before a job exists: wrong kind or role, a fixed foreign account, nothing to anchor, daily budget */
  async function preflight(orgId, kind) {
    if (!ANCHOR_KINDS.includes(kind)) throw err(400, "invalid_request", `kind 必須是 ${ANCHOR_KINDS.join("／")}`);
    if (kind === "audit-head" && !isRoot(orgId)) throw err(403, "forbidden", "只有平台營運能錨定稽核鏈頭");
    const problem = accountProblem();
    if (problem) throw err(409, "anchor_account_mismatch", problem);
    const open = jobs.find((j) => j.orgId === orgId && j.kind === kind && j.state === "queued");
    if (open) return open; // coalesce: the queued job will pick up these changes as well
    await funded();
    if (kind === "status-lists" && !(await pendingFor(orgId)).length) throw err(409, "nothing_to_anchor", "所有狀態清單都已錨定到最新版本");
    if (kind === "audit-head") {
      if (!(await P.Audit.verify()).ok) throw err(409, "audit_chain_broken", "稽核帳本的雜湊鏈已經斷掉，不能錨定");
      if (P.Anchor.list().at(-1)?.seq === P.Anchor.head()?.seq) throw err(409, "nothing_to_anchor", "最新的稽核紀錄已經錨定過");
    }
    quota(orgId);
    return null;
  }
  async function funded() {
    let balance = null;
    try { balance = await sender.balance(); } catch { /* RPC unreachable: let the job try, it reports the failure */ }
    if (balance === 0n) throw err(409, "account_unfunded", `伺服器的上鏈帳戶 ${wallet.address} 沒有 Sepolia ETH，請先到水龍頭領取測試幣`);
  }
  function quota(orgId) {
    const today = stamp().slice(0, 10);
    const used = jobs.filter((j) => j.orgId === orgId && j.createdAt.slice(0, 10) === today).length;
    if (used >= dailyLimit) {
      const midnight = new Date(today + "T00:00:00Z").getTime() + 864e5;
      const wait = Math.max(1, Math.ceil((midnight - now().getTime()) / 1000));
      throw err(429, "quota_exceeded", `今天（UTC）已經送出 ${used} 個上鏈工作，達到每日上限 ${dailyLimit}`, { headers: { "Retry-After": String(wait) } });
    }
  }

  async function request(orgId, kind) {
    const open = await preflight(orgId, kind);
    if (open) return { job: view(open), coalesced: true };
    const at = stamp();
    const job = { id: "anc_" + randomUUID(), orgId, kind, state: "queued", account: wallet.address, createdAt: at, updatedAt: at };
    jobs.push(job);
    save();
    kick();
    return { job: view(job), coalesced: false };
  }

  /* ---------- one credential's lifecycle on EAS, written by the platform account ---------- */
  const recordsHere = (vc) => P.ChainStatus.kind(vc) === "eas" && P.VcEngine.status.account(vc).toLowerCase() === wallet.address.toLowerCase();
  /* Publish the platform account as the tenant's on-chain status account (the account signs the consent itself);
     the tenant's next EAS credentials name it. Must run inside mutate. */
  async function bindAccount(orgId) {
    if (P.ChainStatus.account(orgId)?.toLowerCase() === wallet.address.toLowerCase()) return null;
    const signature = await wallet.signMessage(P.ChainStatus.message(orgId, wallet.address));
    return P.ChainStatus.bind(orgId, wallet.address, signature);
  }
  /* The state this credential is heading to: confirmed events, then the ones still queued, in order.
     "unrecorded" until an issuance is confirmed or queued */
  function intent(vcId) {
    const rec = S().credentials[vcId];
    const actions = [...(rec?.chainLog ?? []).map((l) => l.action),
      ...jobs.filter((j) => j.kind === "credential" && j.credentialId === vcId && (j.state === "queued" || j.state === "submitted")).map((j) => j.action)];
    let state = "unrecorded";
    for (const a of actions) state = { issued: "active", suspended: "suspended", reinstated: "active", revoked: "revoked" }[a] ?? state;
    return state;
  }
  async function requestCredential(orgId, vcId, action) {
    if (!CREDENTIAL_ACTIONS.includes(action)) throw err(400, "invalid_request", `action 必須是 ${CREDENTIAL_ACTIONS.join("／")}`);
    const rec = S().credentials[vcId];
    if (!rec || rec.issuerOrg !== orgId) throw err(404, "not_found", "找不到這張憑證（或你不是它的發證者）");
    if (!recordsHere(rec.vc)) throw err(409, "chain_status", `這張憑證的鏈上狀態不是由平台帳戶 ${wallet.address} 記錄（要用 EAS，並由發證者綁定的帳戶自己送交易）`);
    await funded();
    quota(orgId);
    const at = stamp();
    const job = { id: "anc_" + randomUUID(), orgId, kind: "credential", credentialId: vcId, action, state: "queued", account: wallet.address, createdAt: at, updatedAt: at };
    jobs.push(job);
    save();
    kick();
    return { job: view(job), coalesced: false };
  }

  /* ---------- the single writer ---------- */
  const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));
  async function sendJob(j) {
    if ((await sender.balance()) === 0n) throw new Error(`伺服器的上鏈帳戶 ${wallet.address} 沒有 Sepolia ETH，請先到水龍頭領取測試幣`);
    if (j.kind === "credential") return sendCredential(j);
    const problem = accountProblem();
    if (problem) throw new Error(problem);
    const schema = j.kind === "audit-head" ? "anchor" : "statusList";
    await ensureSchema(j, schema);
    const att = (values) => ({ recipient: ethers.ZeroAddress, expirationTime: 0, revocable: false, refUID: ethers.ZeroHash, data: P.easEncode(schema, values), value: 0 });
    let method, args;
    if (j.kind === "status-lists") {
      const pending = await pendingFor(j.orgId);
      if (!pending.length) return false; // another job anchored them meanwhile
      j.lists = pending.map((p) => ({ url: p.list.url, purpose: p.list.purpose, digest: p.digest }));
      method = "multiAttest";
      args = [[{ schema: P.easSchemaUid(schema), data: j.lists.map((l) => att([l.url, l.digest])) }]];
    } else {
      if (!(await P.Audit.verify()).ok) throw new Error("稽核帳本的雜湊鏈已經斷掉，不能錨定");
      const head = P.Anchor.head();
      if (P.Anchor.list().at(-1)?.seq === head.seq) return false;
      j.auditSeq = head.seq;
      method = "attest";
      args = [{ schema: P.easSchemaUid(schema), data: att(["0x" + head.hash, head.seq]) }];
    }
    j.tx = (await sender.send(method, args)).hash;
    j.state = "submitted";
    return true;
  }
  /* The first use of a schema registers it (one extra transaction, shared by everyone afterwards) */
  async function ensureSchema(j, schema) {
    if (j.schemaTx) return sender.receipt(j.schemaTx); // sent before a retry or restart: wait for it, don't send again
    const reader = P.EAS.reader(rpcUrl);
    try {
      if (await reader.schemaExists(P.easSchemaUid(schema))) return null;
    } finally {
      reader.close?.();
    }
    const s = P.EAS.schemas[schema];
    const reg = await sender.send("register", [s.def, ethers.ZeroAddress, s.revocable]);
    j.schemaTx = reg.hash;
    save();
    return sender.receipt(reg.hash);
  }
  async function sendCredential(j) {
    const rec = S().credentials[j.credentialId];
    if (!rec) throw new Error("找不到這張憑證");
    if (!recordsHere(rec.vc)) throw new Error(`這張憑證的鏈上狀態不是由平台帳戶 ${wallet.address} 記錄`);
    const st = await P.VcEngine.status.onChain(rec.vc, { rpcUrl });
    const refusal = P.ledgerRefusal(st, j.action);
    if (refusal) {
      // Our own earlier event may be confirmed but not yet in this RPC's logs: wait for it rather than give up
      if ((rec.chainLog?.length ?? 0) > st.history.length) throw Object.assign(new Error(`鏈上還讀不到前一筆紀錄（${refusal}）`), { code: "TIMEOUT" });
      throw new Error(refusal);
    }
    const schema = P.easVcEventSchema(j.action);
    if (schema) await ensureSchema(j, schema);
    const { method, args } = await P.easVcEventTx(j.action, rec.vc, st);
    j.tx = (await sender.send(method, args)).hash;
    j.state = "submitted";
    return true;
  }
  /* The platform reads its attestations back and records them; an RPC a few blocks behind gets a few retries */
  async function record(j) {
    if (j.kind === "credential") { // the receipt said the transaction went through; log it on the credential and in the audit trail
      await mutate(() => P.ChainStatus.log(j.credentialId, j.action, j.tx, "，平台帳戶代送"));
      return;
    }
    for (let i = 0; ; i++) {
      try {
        await mutate(() => (j.kind === "audit-head"
          ? P.Anchor.accept(j.uids.at(-1), { tx: j.tx, block: j.block })
          : P.StatusLedger.accept(j.uids, { tx: j.tx, block: j.block })));
        return;
      } catch (e) {
        if (/已經登記過/.test(e.message)) return; // recorded before a restart
        if (!/找不到這筆 attestation/.test(e.message) || i >= 4) throw e;
        await sleep(retryDelayMs);
      }
    }
  }
  async function run(j) {
    try {
      if (j.state === "queued") {
        const sent = await sendJob(j);
        delete j.note;
        save();
        if (!sent) {
          j.state = "confirmed";
          j.note = "沒有需要錨定的內容（已由較早的工作錨定），沒有送出交易";
          return;
        }
      }
      const rc = await sender.receipt(j.tx);
      j.block = rc.block;
      j.uids = rc.uids;
      save();
      await record(j);
      j.state = "confirmed";
      delete j.retryAt;
    } catch (e) {
      const attempt = (j.attempts ?? 0) + 1;
      if (isTransient(e) && attempt <= RETRY_STEPS.length) { // keep its state (queued / submitted) and try again later
        const wait = RETRY_STEPS[attempt - 1] * retryDelayMs;
        j.attempts = attempt;
        j.retryAt = now().getTime() + wait;
        j.note = `區塊鏈節點（RPC）暫時沒有回應：${e.shortMessage || e.message}。${Math.round(wait / 1000)} 秒後重試（第 ${attempt}／${RETRY_STEPS.length} 次）`;
        return;
      }
      j.state = "failed";
      j.error = (e.shortMessage || e.message) + (isTransient(e) ? `（重試 ${RETRY_STEPS.length} 次仍失敗）` : "");
    } finally {
      j.updatedAt = stamp();
      save();
    }
  }
  let running = null;
  function kick() {
    running ??= (async () => {
      for (;;) {
        const j = jobs.find((x) => x.state === "queued" || x.state === "submitted"); // strictly oldest first, even while it waits to retry
        if (!j) return;
        const wait = (j.retryAt ?? 0) - now().getTime();
        if (wait > 0) await sleep(wait);
        await run(j);
      }
    })().finally(() => { running = null; });
    return running;
  }
  if (jobs.some((j) => j.state === "queued" || j.state === "submitted")) kick(); // resume after a restart

  return {
    address: wallet.address,
    request,
    requestCredential,
    bindAccount,
    intent,
    recordsHere,
    async account() {
      let balance = null, problem = null;
      try { balance = (await sender.balance()).toString(); } catch (e) { problem = `讀不到餘額：${e.shortMessage || e.message}`; }
      return {
        address: wallet.address, chain_id: SEPOLIA, network: "sepolia", balance_wei: balance,
        anchoring_account: P.Anchor.account(), published_account: P.Anchor.publishedAccount(),
        usable: !accountProblem() && balance !== null && balance !== "0",
        problem: accountProblem() ?? (balance === "0" ? "帳戶沒有 Sepolia ETH" : problem),
        daily_limit: dailyLimit,
      };
    },
    list: (orgId) => jobs.filter((j) => isRoot(orgId) || j.orgId === orgId).map(view).reverse(),
    get(orgId, id) {
      const j = jobs.find((x) => x.id === id);
      return j && (isRoot(orgId) || j.orgId === orgId) ? view(j) : null;
    },
    idle: () => running ?? Promise.resolve(),
  };
}
