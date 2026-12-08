/* Runs the platform's services on the server: the same files the browser prototype loads (js/ engines and
   building blocks, platform/js/services.js and seed.js), inside one vm context. localStorage is backed by the
   file store, so the state survives restarts; the official did:web resolver comes from npm.
   Every mutating call goes through one queue (the services keep their state in one object), and after each
   call newly published credentials and status list versions are archived. */
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";
import { ethers } from "ethers";
import * as didResolver from "did-resolver";
import * as webDidResolver from "web-did-resolver";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const FILES = ["js/vc.js", "js/did-key.js", "js/did-web.js", "js/status.js", "js/did-ethr.js", "js/vc-ledger.js", "js/eas.js", "js/vp.js",
  "js/sd-jwt.js", "js/vc-engine.js", "js/dpp-engine.js", "platform/js/services.js", "platform/js/seed.js"];

export async function createRuntime(store, { onProgress = () => {} } = {}) {
  const localStorage = {
    getItem: (k) => (k === "dppPlatform.v1" ? store.read() : null),
    setItem: (k, v) => { if (k === "dppPlatform.v1") store.write(String(v)); },
    removeItem: (k) => { if (k === "dppPlatform.v1") store.clear(); },
  };
  const ctx = vm.createContext({ crypto: globalThis.crypto, TextEncoder, TextDecoder, fetch, AbortController,
    setTimeout, clearTimeout, URL, Headers, Request, Response, atob, btoa, Blob, CompressionStream, DecompressionStream,
    console, localStorage, ethers });
  ctx.globalThis = ctx.window = ctx.self = ctx;
  for (const f of FILES) vm.runInContext(fs.readFileSync(path.join(ROOT, f), "utf8"), ctx, { filename: f });
  // Top-level consts don't land on the context object, so collect the services with a script
  const P = vm.runInContext(`({ Store, Hosting, Audit, KMS, Signer, DidService, StatusService, Trust, Issuance, Catalog, Passports,
    Registry, Verify, Access, Events, VcEngine, DppEngine, POLICY, TIERS, Anchor, StatusLedger, ChainStatus, EAS, ETHR, easSchemaUid, easEncode, ledgerBindMessage, ledgerRefusal, easVcEventTx, easVcEventSchema, vcStatusKey, vcDigest, bootPlatform })`, ctx);
  P.WEB = vm.runInContext("WEB", ctx);
  P.WEB.importResolver = async () => [didResolver, webDidResolver];
  // vm scripts can't import(); the SD-JWT library comes from npm, the same version the page loads from the CDN
  vm.runInContext("SDJWT", ctx).importLib = () => import("@sd-jwt/sd-jwt-vc");
  await P.bootPlatform(onProgress);

  const archived = new Set();
  function archiveNew() {
    const S = P.Store.state;
    for (const [id, rec] of Object.entries(S.credentials)) {
      if (archived.has(id)) continue;
      store.archive(rec.kind, rec.vc);
      archived.add(id);
    }
    for (const list of Object.values(S.statusLists)) {
      for (const v of list.versions ?? []) {
        const key = `${list.id}@${v.validFrom}`;
        if (archived.has(key)) continue;
        store.archive("statuslist", v);
        archived.add(key);
      }
    }
  }
  archiveNew();

  let chain = Promise.resolve();
  /* Serialise every change; a failed call doesn't block the next one */
  function mutate(fn) {
    const run = chain.then(async () => {
      try {
        return await fn(P);
      } finally {
        P.Store.save();
        archiveNew();
      }
    });
    chain = run.catch(() => {});
    return run;
  }
  return { P, mutate };
}
