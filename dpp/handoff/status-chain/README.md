# Status management and on-chain anchoring API — frontend handoff

The DPP platform backend (`server/platform/`) revokes, suspends and reinstates credentials and anchors status lists
and its audit chain on Sepolia. This folder is what a frontend or integration developer needs to build on it
without touching keys or wallets: **the server signs status lists with the issuer's key and sends the Ethereum
transactions from its own account.** Course demo on a test network; not a production service.

| File | What it is |
|-|-|
| `openapi.json` | The contract (OpenAPI 3.1): seven paths, request/response schemas, error codes |
| `client.mjs`, `client.d.ts` | A small client (browser or Node 20+, no dependencies) with typed results, `Idempotency-Key` handling, retries and job polling |
| `mock-api.mjs` | The mock itself: a request handler with no Node imports, so it also runs inside a web page |
| `mock-server.mjs` | `mock-api.mjs` behind a loopback HTTP server: no signing, no chain, jobs confirm on a timer |
| `demo.html` | The API demo as a web page: 14 steps, each showing the HTTP request and response; mock in the page, or a local backend with two API keys |
| `SHA256SUMS.json` | SHA-256 of every file here (`npm run handoff:sums` regenerates it) |

The contract test `test/status-chain-test.mjs` (`npm run test:status-chain`) runs the same scenario through
`client.mjs` against the mock and against the real backend, whose chain is replaced by an in-memory EAS.

## Start

The quickest look: open `demo.html` (on the site at https://chenyan1114.github.io/dpp/handoff/status-chain/demo.html, or from `npm run platform-server` at http://localhost:4000/handoff/status-chain/demo.html). It needs http(s), because module scripts don't load from `file://`. Its backend mode keeps the two API keys in the tab's memory only. Opened from a local demo backend (`http://localhost:…`), it fills them in from `GET /api/v1/demo/api-keys`, which answers only same-origin pages over a direct loopback connection and carries no CORS header; a backend started with `--public-url` always refuses it.


Against the mock (nothing else needed):

```sh
node handoff/status-chain/mock-server.mjs --port 8790
```

Tokens: `mock-tenant-a` (issuer of three credentials), `mock-tenant-b` (their holder), `mock-operator` (platform
operator). Never send a real API key to the mock.

Against the backend: `npm run platform-server` (http://localhost:4000). The first start writes one API key per tenant
to `data/platform/api-keys.local.json` (`tqv` issues ISO certificates, `fantech` holds them, `platform` is the
operator), and creates the platform's anchoring account in `data/platform/chain-key.json`. Its address is printed
at startup and returned by `GET /api/v1/chain/account`. To anchor on Sepolia for real, send that address some
Sepolia ETH from a faucet. The private key never leaves the data directory (gitignored); a production deployment
would keep it in a KMS (Cloud KMS signs secp256k1).

```js
import { DppStatusChainClient, newKey, withRetry } from "./client.mjs";
const api = new DppStatusChainClient("http://127.0.0.1:8790", "mock-tenant-a");

const cred = (await api.credentials()).find((c) => c.issued && c.status === "active");
const key = newKey();                                        // one key per intended operation
const req = { credential_id: cred.id, action: "revoke", anchor: true };
const res = await withRetry(() => api.transition(req, key)); // retries reuse the same key and payload
const job = await api.waitForAnchor(res.anchor.id, { onUpdate: (j) => console.log(j.state) });
console.log(job.tx_hash, job.attestations);
```

## Flow and rules

1. `GET /api/v1/credentials`: the tenant's credentials (`issued: true` means this tenant issued it).
2. `GET /api/v1/credentials/status?credential_id=…`: its state, the status list entries, and whether each list's current
   version is anchored (`never`, `current`, `behind`).
3. `POST /api/v1/credentials/transition` `{ credential_id, action, anchor? }` (issuer only):
   - `suspend`: active → suspended. `reinstate`: suspended → active. `revoke`: active or suspended → revoked.
   - **Revocation is final**: anything after it returns 409 `already_revoked`.
   - The change takes effect immediately: the list is re-signed and republished.
   - `anchor: true` also queues an anchoring job. If that request is refused, the transition still stands and
     `anchor` carries the error.
4. `POST /api/v1/chain/anchors` `{ kind }` returns **202** with a job:
   - `status-lists` anchors every status list of the tenant whose current version isn't anchored yet, in one
     transaction.
   - `audit-head` anchors the audit chain head (platform operator only).
   - A request for a kind that already has a queued job returns that job.
5. `GET /api/v1/chain/anchors/{id}`: the job moves `queued → submitted → confirmed`, or ends as `failed`.
   - `submitted` has `tx_hash`.
   - `confirmed` means the receipt was read and the platform read its attestations back and checked them.
   - Poll it, or use `waitForAnchor`.

**Idempotency.** `transition` and `chain/anchors` require `Idempotency-Key` (8–128 visible ASCII):
- Create one per intended operation and keep it with the exact payload.
- After a timeout, a network error, 502 or 503, resend the same request with the same key. You get the stored
  response, with `Idempotent-Replayed: true`, and nothing happens twice: no second transaction.
- The same key with a different payload returns 409 `idempotency_conflict`.
- Only successful responses are stored, for 24 hours.
- Never retry 400, 403 or 409 automatically. 429 carries `Retry-After`.
- On-chain credentials: `POST /api/v1/credentials/iso` (not part of this contract) with `ledger: "eas", anchor: true`
  binds the platform account as the issuer's status account (published in its did.json), issues a credential whose
  `credentialStatus` names that account, and queues a `credential` job (`issued`); the response is
  `{ credential, anchor }`. Its transitions then queue `suspended` / `reinstated` / `revoked` jobs, which run in order.
  The mock does not simulate these.
- Anchoring jobs retry transient RPC errors (rate limits, timeouts) on the server by themselves: the job keeps its
  state, `attempts` counts the retries, `retry_at` and `note` say when and why. Keep polling; only `failed` is final.

**Errors** are `{ error, error_description }`. `error` is a stable code; the description is Traditional Chinese for
display. Codes:

| Status | Codes |
|-|-|
| 400 | `invalid_request`, `idempotency_key_required` |
| 401 | `unauthorized` |
| 403 | `forbidden` |
| 404 | `not_found` (also for a credential or job of another tenant) |
| 409 | `invalid_transition`, `already_revoked`, `chain_status`, `nothing_to_anchor`, `anchor_account_mismatch`, `account_unfunded`, `audit_chain_broken`, `idempotency_conflict`, `idempotency_in_progress` |
| 429 | `quota_exceeded` (default 20 anchoring jobs per tenant per UTC day), `rate_limited` |

An error from a proxy or the network may not be JSON. `client.mjs` reports those as status 0 or `http_<status>`.

**What a successful job means.** The platform's account wrote EAS attestations (schema `statusList`: list URL and
SHA-256 of the JCS-canonicalised list credential; schema `anchor`: audit head and sequence). The account is published
in the platform's did.json (`DppAnchorAccount`). Verifiers read the attestations from Sepolia directly and compare
the status list they were served with the newest anchored version: an older one is a rollback, an unknown one a
swap. They don't need this API, and its answer is not proof of anything. Credentials whose status is recorded on
chain by the issuer's own account (`status: "chain"`) don't use status lists; `transition` refuses them with
`chain_status`.

## Delivery

Use synthetic data only. Never log or commit API keys or `chain-key.json`. Report contract gaps against `openapi.json`.
