# ISO Certificate → Verifiable Credential (DPP exercise)

Turns an ISO certificate into a **W3C Verifiable Credential v2.0**, signed and verified with DIDs. It's the first piece of a Digital Product Passport (DPP), built as a teaching demo for a course assignment. The page itself is in Traditional Chinese.

**Live demo: https://chenyan1114.github.io/dpp/**

## Features

- **VC engine** (`js/vc-engine.js`, `VcEngine`): the core layer of the reference architecture (NTU "VC 服務大平台"), DOM-free, split into its four engines: `issuance` (build any VC 2.0, pick its `credentialStatus`, sign VCs and VPs, `digestSRI` links), `verification` (structure + signature + status in one report with a verdict, with an ISO profile for the demo's certificates and a generic one for everything else; VPs; challenge verifiers), `status` (revoke / suspend / reinstate through status lists, or on chain through a wallet) and `keys` (DIDs plus a custodial key lifecycle: create, unseal to a non-extractable handle, rotate, revoke, did.json). Every engine emits events (the architecture's webhook layer). The page, the DPP engine and the platform all go through it; the platform's KMS uses its custodial keys and its "事件通知" page lists the events.
- **DPP engine** (`js/dpp-engine.js`, `DppEngine`, card 6): ERP exports enter through adapters (strategy pattern: SAP-style fields, generic JSON, CSV) and an editable field mapping table; product groups (electronics, batteries, textiles) define ESPR-style fields, each with a tier (public / restricted / authority) and whether it is required. A passport is a public `DigitalProductPassportCredential` keyed by its GS1 Digital Link path, with linked certificates bound by `digestSRI`, plus one SD-JWT VC (`PassportRestrictedSection`) in which every restricted and authority field is its own selectively disclosable claim. The resolver answers per role (Public, Partners, Government) and per `Accept` / `User-Agent`: HTML for people, JSON for systems; partners and authorities get the SD-JWT with only their tiers disclosed and check the issuer's signature themselves. The platform prototype uses the same engine.
- **did:key (Ed25519)** issues and verifies with the W3C-standard `eddsa-jcs-2022` cryptosuite and works offline.
- **did:web** ties the issuer to a domain: the DID document is published at `https://<domain>/.well-known/did.json` and resolved with `web-did-resolver`; signatures use the same standard `eddsa-jcs-2022`. The page can generate the `did.json` to publish, and until it's online the page simulates it locally (with a warning).
- **did:ethr (Sepolia)** signs with secp256k1. Verification resolves the issuer's DID document from the Ethereum testnet with `ethr-did-resolver`.
- **MetaMask delegation**: a MetaMask account acts as the issuer and authorizes (`addDelegate`) or revokes (`revokeDelegate`) the page's signing key through the ERC-1056 registry. Once a key is revoked, VCs signed with it no longer verify.
- **VC history on chain**: with a MetaMask issuer, the VC carries a `credentialStatus` pointing at the ERC-1056 registry, and the issuer can record the VC's issuance (with a SHA-256 of the signed VC), suspension, reinstatement and revocation there as attribute events (`setAttribute`, names under `dpp/vc/…`, so the resolver keeps them out of the DID document). The record is append-only, timestamped by the chain and writable only by the DID's owner. Verification reads the issuer's events back: revoked or suspended fails, a digest mismatch fails, no record yet is a warning. The page also shows the issuer's whole on-chain timeline, key delegations included. `EthrVcLedgerStatus2026` is this demo's own status type, not a W3C standard.
  The same history can go to the **Ethereum Attestation Service** (EAS, already deployed on Sepolia) instead: issuing is an attestation (`bytes32 dppVcIdHash, bytes32 dppVcDigest`), revoking revokes it, suspending is a second attestation pointing at the first (`refUID`) and reinstating revokes that one. Schemas are registered on first use. Only attestations by the issuer's own address count, and each record can be viewed on easscan. Type `EasVcStatus2026`, also this demo's own.
- **Revocation and suspension** (W3C Bitstring Status List): a VC issued by a did:web issuer carries two `BitstringStatusListEntry` items pointing at `https://<domain>/status/revocation.json` and `suspension.json`, next to its `did.json`. Each list is itself a VC signed by the issuer: 131072 bits, GZIP + base64url, bit 0 left-most (the W3C example list decodes in the tests). Verification checks the list's signature, issuer and purpose, then the VC's bit. Card 3 revokes (final), suspends or reinstates a VC by signing a new list version; until it's published the page uses its own copy with a warning. `npm run publish-status -- <file>` puts a downloaded list on the site.
- **Product-passport QR code**: a signed VC is compressed into the link's `#vc=…` fragment (never sent to the server) and drawn as a QR code. Scanning it opens the page, which verifies the credential automatically, the way a customs officer or customer would check a product label.
- **Verifiable Presentations**: the holder wraps one or more VCs into a VP and signs it (`proofPurpose: authentication`); the verifier checks the holder's signature, every VC's issuer signature and holder binding (`credentialSubject.id` = `holder`). Phase 2 adds a verifier-issued Presentation Request: the VP binds its single-use, expiring `challenge` and the verifier's `domain`, and a VP sent to another verifier, replayed, or answered too late is rejected with `AudienceMismatchError`, `ChallengeReusedError` or `ChallengeExpiredError`.
- **Selective disclosure (SD-JWT VC)**: a signed VC can also be issued as an SD-JWT VC (IETF draft-ietf-oauth-sd-jwt-vc, the EUDI wallet format) with the official `@sd-jwt/sd-jwt-vc` library, EdDSA from WebCrypto (did:key / did:web issuers and holders). Every subject claim becomes a salted SHA-256 digest; the holder attaches only the disclosures it picks, and a Key Binding JWT signed with the key named in `cnf.kid` carries the verifier's nonce, audience and `sd_hash`, so the same typed errors as the VP phase apply and adding a disclosure afterwards is caught. It keeps the VC's id and `credentialStatus`, so revoking one revokes both. Card 4 presents only the ticked fields to customs or the retailer, and draws the SD-JWT as a diagram (`js/sd-view.js`): the issuer-signed JWT, the disclosures and the KB-JWT in colour, each digest in the JWT linked to the decoded `[salt, claim, value]` that fills it, the hidden ones locked, and the `sd_hash` check. It previews what the verifier would get while fields are ticked; card 6 and the platform console use the same diagram.
- **EUDI wallet (e.g. Lissi)**: an optional Node backend (`server/`) issues the ISO certificate to a phone wallet as an SD-JWT VC over OpenID4VCI (pre-authorized code flow, key-bound via `cnf.jwk`, every claim selectively disclosable) and requests it back over OpenID4VP (DCQL, `direct_post`, signed request object with `x509_san_dns` / `x509_hash`, or unsigned `redirect_uri`). The wallet's Key Binding JWT must carry this request's `nonce` and the verifier's `client_id` as `aud`; the same four typed errors as the VP phase apply. Every credential also gets an index in an IETF Token Status List (`statuslist+jwt`, 2 bits per credential: valid / revoked / suspended, `@owf/token-status-list`), served at `/status/iso-certificates`; card 5 lists the issued credentials with revoke / suspend / reinstate buttons, and the verifier rejects revoked or suspended credentials.
- **Platform prototype** (`platform/`, live at https://chenyan1114.github.io/dpp/platform/): the frontend of the product-grade platform from the architecture plan, with role-based portals for a brand, a certification body, a repairer and the platform operator, plus the public scan page and a verifier. A mock backend in the browser stands in for the services: a KMS (keys sealed in `localStorage`), did:web hosting with key rotation, W3C Bitstring Status Lists for suspension and revocation, an EBSI-style trust registry (root → accreditation body → certification body), passports with public / restricted / authority tiers, a mock EU DPP registry, OID4VP-style authorised access, and selective disclosure (every held credential also comes as an SD-JWT VC; the repairer can reveal only, say, the authorised scope, and the restricted passport fields come back as an SD-JWT disclosing just the role's tiers), an optional on-chain status per credential (chosen when issuing: status lists by default, or EAS attestations or ERC-1056 events written by an Ethereum account the issuer binds with a signed consent and publishes in its did.json as a `DppLedgerAccount` service, so verifiers only trust that account's records), a hash-chained audit ledger whose head can be anchored on Sepolia through EAS with MetaMask (one transaction covers every entry so far; the anchoring account is published in the platform's did.json). Every status list version is anchored the same way (all changed lists in one `multiAttest` transaction), and verification compares the list it was served with the newest anchored version: an old list (a rollback to before a revocation) or a swapped one fails instead of passing. The ledger page demonstrates why: an insider who edits an entry and recomputes every later hash keeps the hash chain intact, but no longer matches the anchor. Every credential is really signed and verified with the shared code in `js/`.
- Verification separates errors (✗: violates VC Data Model v2.0 or the signature doesn't match) from warnings (⚠: only differs from this demo's expectations). VCs produced elsewhere can be uploaded and verified too.

All cryptography uses the browser's WebCrypto and existing libraries (ethers.js, ethr-did-resolver, web-did-resolver; qrcode-generator for the QR code); nothing is hand-rolled. The EUDI backend uses the OpenWallet Foundation's `@openid4vc/*` and `@sd-jwt/*` libraries plus `jose`.

## Run locally

```bash
python -m http.server 8000
```

Then open http://localhost:8000. Opening `index.html` directly also works, except for MetaMask, which doesn't support `file://` pages.

## EUDI wallet backend

```bash
npm run server
```

This serves the page and the wallet endpoints on http://localhost:3000. Phone wallets only talk to HTTPS, so expose
it through a tunnel (for example `cloudflared tunnel --url http://localhost:3000`) and restart with that URL, which
becomes the credential issuer and the verifier's `client_id` host:

```bash
npm run server -- --public-url https://<name>.trycloudflare.com
```

To issue under your own domain instead of the tunnel's, add `--issuer-id https://<your domain>` and publish
`<tunnel URL>/.well-known/jwt-vc-issuer` (public key only) at `https://<your domain>/.well-known/jwt-vc-issuer`.
Credentials then carry `iss` = your domain, and the server certificate lists your domain as well. This demo issues as
`https://chenyan1114.github.io`, the same domain as its did:web issuer.

Open the tunnel URL; card 5 shows two QR codes (issue, present) that a whole room can scan at once. They carry only `credential_offer_uri` / `request_uri`, and the backend mints a fresh single-use pre-authorized code or nonce for every scan. Results appear live below the QR codes, and the card can go full screen for a projector. The server's signing key and
self-signed certificate are kept in `server/keys/` (gitignored). Real wallets check issuers and verifiers against EU
trust lists, so a wallet may warn about or refuse this demo's self-signed certificate.

Without a phone, `node test/wallet-sim.mjs "<offer link>" "<request link>"` plays the wallet against a local server.

## DPP platform backend

```bash
npm run platform-server
```

Runs the platform's services on the server (the same `js/` engines and `platform/js/services.js` the browser
prototype uses, loaded into a Node `vm`) at http://localhost:4000, with:

- **persistence** in `data/platform/` (gitignored): `state.json` written atomically, rotating backups, and an
  append-only archive of every published credential and status list version, named by its SHA-256;
- a **GS1 Digital Link resolver**: `GET /01/<GTIN>/21/<serial>` returns the public passport page to browsers and
  the passport VC to systems (`Accept`, then `User-Agent`), so label QR codes work from any device once the server is
  reachable (add `--public-url https://…` behind a tunnel);
- a **REST API** described at `/api/v1/openapi.json`: public passport JSON, verification, hosted did.json and status
  lists, the authorised-access flow (challenge → VP or SD-JWT → the restricted SD-JWT, disclosed per role), and for tenants (`Authorization: Bearer
  <key>`) products, ERP imports through the DPP engine, drafts and publishing, credential status, the custodial
  wallet, events and audit. Tenant keys are created on first start in `data/platform/api-keys.local.json` (only their
  SHA-256 is kept in `keys.json`); requests are rate limited per key.

The server also serves the **platform console** at http://localhost:4000/platform/. Served this way, the console
runs in server mode (`platform/js/remote.js`): people sign in with an email and password, see only their own
organisation's data plus public data (private keys never leave the server), and every change goes through the API.
Each tenant has members with roles (viewer, editor, admin); admins add members (with a one-time password) and create
or revoke API keys on the console's settings page. Sessions are HttpOnly, SameSite=Strict cookies, passwords are
stored as scrypt hashes, login attempts are rate limited, and writes from a session must be JSON. The demo admins'
passwords are written on first start to `data/platform/demo-users.local.json` (set `--demo-password` to choose one).
For a local classroom demo, a "目前身分（本機示範）" dropdown also switches between those demo accounts without a
password, like the offline demo's organisation switcher. The server decides, not the page: it offers this only when
started without `--public-url`, and only for requests addressed to `localhost` / `127.0.0.1` from this machine that
carry no proxy headers (`X-Forwarded-For`, `CF-Connecting-IP`, `Forwarded`, …), because a tunnel also connects from
127.0.0.1. Only accounts listed in `demo-users.local.json` can be chosen, and the session keeps that account's role.
`--no-demo-switch` turns it off.
The tamper, rollback and on-chain anchoring demos work in server mode too: tampering and rollback change only the browser's copy and are verified in the browser, while anchoring is sent by the operator's MetaMask and then submitted to the server (`POST /api/v1/anchors`, `/api/v1/status-anchors`), which reads each attestation back from Sepolia and records it only if its hash matches its own ledger or a status list version it published.
Opened from GitHub Pages or a plain file server, the same console still runs the offline demo in `localStorage`.
The file store can be replaced by a database behind the same interface.

**Status management and anchoring API** (contract and handoff package in [`handoff/status-chain/`](handoff/status-chain/README.md)):
API clients revoke, suspend and reinstate credentials and anchor on Sepolia without keys or wallets of their own.
- `POST /api/v1/credentials/transition` changes a credential's state: revocation is final, and invalid moves return 409. The server re-signs the status list with the issuer's key.
- `POST /api/v1/chain/anchors` returns 202 with a job that moves `queued → submitted → confirmed | failed` (`GET /api/v1/chain/anchors/{id}`).
- The platform's own account (`server/platform/chain.mjs`, key in `data/platform/chain-key.json`, printed at startup) sends the EAS transactions, one at a time. A status-lists job anchors all of a tenant's changed lists in one `multiAttest`. After the receipt, the platform reads its attestations back and records them with the same checks as the MetaMask path. The account is published in the platform's did.json.
- Writes require an `Idempotency-Key` (`server/platform/idempotency.mjs`): a retry with the same key and payload returns the stored response, so a network error never causes a second transaction.
- Unfunded accounts, a foreign anchoring account and the daily job budget are refused up front.
- To anchor for real, send the printed address some Sepolia ETH; `--chain-rpc` picks the RPC.
- [`handoff/status-chain/demo.html`](handoff/status-chain/demo.html) is the same demo as a web page (deployed with the site, and served by the backend; linked from the console's sidebar). By default the mock answers inside the page, so it works on GitHub Pages; the backend mode calls a local backend with two API keys kept in memory. Its 「簽發也上鏈」 option issues with `ledger: "eas", anchor: true`: the platform account is published in the issuer's did.json and writes the credential's issuance, suspension, reinstatement and revocation to EAS on Sepolia, one transaction per event, in order. Opened from a local demo backend, the page fills both keys in from `GET /api/v1/demo/api-keys` (same gates as the demo account switch, plus same-origin only and no CORS). API error responses carry CORS headers too, so such a page can read 4xx answers.
- `npm run demo:status-chain` narrates the whole flow, printing every request and response. It runs the backend code on a temporary directory with an in-memory chain by default; add `--mock` for the mock, `--url http://localhost:4000` for a running backend (real Sepolia), or `--step` to pause between steps.

## Tests

```bash
npm install
```

```bash
npm test
```

Requires Node 20+ and network access. The suite covers:
- the W3C test vector;
- issuing, verifying and tamper detection for every DID method;
- did:web hosting scenarios (published, not yet published, rotated key, wrong id) with a simulated web server;
- resolution of real Sepolia DIDs and a real did:web;
- VP phase 1 (holder signature, holder binding, replay still passes) and phase 2 (audience mismatch, reused/expired/unknown challenge, tampered domain);
- SD-JWT VC: issued from a signed VC (header, `cnf`, every claim a digest), partial disclosure with key binding, replay, wrong audience, no KB-JWT, a disclosure added after signing (`sd_hash`), a forged disclosure, an edited JWT, another key answering for the holder, an expired credential, a secp256k1 issuer refused, the CDN module version matching npm, and the structure used by the diagram (digests matched to disclosures, `sd_hash` mismatch and forged disclosures flagged, a partner's passport SD-JWT with the authority tier locked);
- on-chain status for a did:web issuer: the writing account must be published in its did.json (`DppLedgerAccount`), a did:ethr issuer writes under its own address;
- the VC engine (the four engines, generic and ISO profiles, signing refusals, VPs, `statusFor`, status dispatch, `digestSRI`, the custodial key lifecycle against a hosted did.json, events) and the DPP engine (GS1 check digits and Digital Link paths, the SAP / CSV / JSON adapters and mapping overrides, missing required fields, the passport VC and the restricted SD-JWT, a swapped or missing certificate, the resolver per role and content type (only the role's tiers disclosed), HTML escaping, roles from a VP);
- the W3C Bitstring Status List (the spec's example list, bit order, publishing, local copy, suspend / reinstate / revoke, a tampered, foreign or wrong-purpose list, an index out of range);
- the registry contract ABI (including `setAttribute`, simulated without sending);
- the VC history on chain: reading a real DID's events from Sepolia, and every state (issued, digest mismatch, suspended, reinstated, revoked is final, another VC's events, unreachable chain) on a simulated chain, plus the encoded transaction;
- EAS: the real Sepolia contract (schema UID formula checked against a real schema, `register`, `attest` and `multiAttest` simulated without sending, a real attestation read back through its logs), then the whole lifecycle on an in-memory EAS (`test/fake-eas.js`), including attestations by someone other than the issuer being ignored.

```bash
npm run test:eudi
```

runs the EUDI backend end to end against a simulated wallet built from the same libraries (no network needed):
issuance, presentation with each `client_id` prefix, two wallets sharing the same QR codes, selective disclosure, rejection of a wrong audience, a
wrong nonce, a replayed response, an expired request and a tampered disclosure, and the Token Status List (the signed list, suspend → fail, reinstate → pass, revoke → fail and final, kept across restarts).

```bash
npm run test:platform-server
```

runs the platform backend end to end over HTTP on a temporary data directory (118 checks): the resolver per
`Accept` / `User-Agent`, API keys and permissions, an SAP import published and resolvable at once, drafts and
versions, repairer access with replay rejection, an SD-JWT presentation revealing only the scope (and the restricted SD-JWT it gets back verifying), status changes by the issuer only, audit, backups and the archive,
a restart that keeps passports, keys and signatures, rate limiting, and accounts: login (wrong password, cookie flags), the console snapshot per tenant and for anonymous visitors (no private keys, no other tenants' restricted fields or SD-JWTs), viewers refused writes, members and API keys managed by admins, a revoked key failing at once, issuing ISO and repairer credentials, key rotation, logout, what the server does and doesn't serve, and anchor submissions checked against an in-memory EAS (accepted when the hash matches, refused for a wrong hash, another account, a duplicate, an unknown attestation or a digest the platform never published), binding a ledger account (admin only, the account's own signature) and a credential issued with EAS status, registered after the server reads the attestation back, then revoked on chain, and the local demo switch (allowed for a direct local request; refused with proxy headers, a tunnel host, a public URL, a non-JSON body, or an account outside the demo list).

```bash
npm run test:status-chain
```

runs the status management and anchoring contract (81 checks, offline). The same scenario goes through the handoff client against the offline mock and against the backend, whose chain is an in-memory EAS:
- suspend, replayed with the same key, the same key with another payload, the holder refused, reinstate, revoke and its finality;
- an anchoring job polled to `confirmed`, nothing left to anchor, the operator-only audit head, another tenant's job hidden.

Then the backend alone:
- verification of the revoked credential confirms the list against the chain;
- the account is published in did.json;
- jobs and idempotency survive a restart, and the key file isn't served;
- a foreign anchoring account, an unfunded account (before and after the job was accepted) and the daily budget are handled;
- the handoff checksums match;
- every contract path is in `/api/v1/openapi.json`.

```bash
npm run test:platform
```

runs the platform prototype's mock backend offline (101 checks): it seeds the demo data, then replays the scenarios
the UI shows, including the four-question verdict, tampering, suspension through the status list, a revoked
accreditation, an untrusted or unauthorised issuer, repairer access with replay rejection, publishing, reloading
from storage, key rotation and revocation, the audit hash chain, anchoring its head (an edit, a full rewrite with recomputed hashes and deleted entries are all caught by the anchor), anchoring status lists (a rolled-back or swapped list fails, an update not yet anchored is a warning), selective disclosure (partial disclosure, replay, wrong audience, added or forged disclosures, another org's key, revocation shared with the W3C version, the resolver per role), migrating version-1 data, and on-chain status per credential (binding with a wrong signature, EAS and ERC-1056 lifecycles, an account the issuer never published).

## Deploy

This course project lives in the public repo
[chenyan1114/chenyan1114.github.io](https://github.com/chenyan1114/chenyan1114.github.io) under `dpp/`, which also
serves the page at https://chenyan1114.github.io/dpp/ (the repo also hosts the did:web document). The local
working copy publishes into it; with that repo cloned next to this one:

```bash
npm run deploy
```

It copies the committed source (`index.html`, `js/`, `img/`, `examples/`, `platform/`, `handoff/`, `server/`, `test/`,
`scripts/`, `package*.json`, this README) into its `dpp/` folder, refuses anything that looks like a private key, then
commits and pushes; GitHub Pages updates in about a minute. Local-only material (`docs/`, `keys/`, `data/`, tooling) is
never copied.
`npm run deploy -- --dry-run` shows what would change without committing.

## Layout

| Path | Contents |
|-|-|
| `index.html` | The page (GitHub Pages entry point) |
| `js/vc.js` | Shared core: JCS, Data Integrity sign/verify flow, the `eddsa-jcs-2022` suite, VC assembly and structural checks |
| `js/did-key.js` | did:key |
| `js/did-web.js` | did:web: domain → DID, `did.json` generation and resolution |
| `js/did-ethr.js` | did:ethr + secp256k1, DID resolution, MetaMask registry writes |
| `js/status.js` | W3C Bitstring Status List: entries, list encoding (shared with `platform/`), signing a new list version, the status check |
| `js/vc-ledger.js` | VC history on chain: ERC-1056 attribute events for issue / suspend / reinstate / revoke, the status check, and which account's records count (`DppLedgerAccount` for non-ethr issuers) |
| `js/eas.js` | Ethereum Attestation Service: schemas, attest / multiAttest / revoke through MetaMask, VC lifecycle as attestations, used by the platform's audit and status list anchoring too |
| `js/vc-engine.js` | VC engine: the one API the page, the DPP engine and the platform use |
| `js/dpp-engine.js` | DPP engine: GS1 paths, product-group fields and tiers, ERP adapters and mapping, passport VCs, role-based resolver |
| `js/vp.js` | Verifiable Presentations: build/sign (holder), verify, and a `Verifier` that issues challenges (also for SD-JWT presentations) |
| `js/sd-jwt.js` | SD-JWT VC: issue (also from a signed VC), choose disclosures, key binding, verify, and `sdJwtAnatomy` (every part decoded, digests linked to disclosures); `@sd-jwt/sd-jwt-vc` imported from a CDN |
| `js/sd-view.js` | Draws an SD-JWT for people: the three parts, digest ↔ disclosure links, locked claims, the key binding (main page and platform) |
| `js/ui.js` | DOM wiring |
| `js/eudi.js` | Card 5: talks to the EUDI backend, shows wallet QR codes, polls for results |
| `js/dpp-ui.js` | Card 6: the DPP engine demo |
| `platform/` | Platform prototype: `index.html` (shell and styles), `js/services.js` (mock backend services), `js/seed.js` (example data), `js/views.js` (pages), `js/app.js` (router) |
| `img/` | The demo's icon (page favicon, wallet credential and verifier logo) |
| `examples/sample-iso-cert.json` | Sample ISO certificate (load it with 「從 JSON 檔匯入」) |
| `test/` | Automated tests and legacy-format VC fixtures |
| `server/platform/` | DPP platform backend: `runtime.mjs` (services in a vm), `store.mjs` (atomic file store, backups, archive), `api.mjs` (REST API, resolver, keys, rate limit), `chain.mjs` (anchoring account and job queue), `idempotency.mjs`, `index.mjs` (CLI) |
| `server/` | EUDI backend: OpenID4VCI issuer, OpenID4VP verifier, Token Status List (`status.mjs`), JSON API for card 5 |
| `handoff/status-chain/` | Handoff package for the status management and anchoring API: OpenAPI contract, client (`client.mjs` + `client.d.ts`), mock (`mock-api.mjs`, `mock-server.mjs`), the demo page `demo.html`, SHA256SUMS (deployed with the site) |
| `scripts/handoff-sums.mjs` | Regenerates a handoff package's SHA256SUMS.json (`npm run handoff:sums`) |
| `scripts/deploy.js` | Publishes the page to chenyan1114.github.io/dpp/ |
| `scripts/publish-status.js` | Publishes status lists downloaded from card 3 to chenyan1114.github.io/status/ |
