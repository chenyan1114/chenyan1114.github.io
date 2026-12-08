/* In-memory stand-in for the EAS contract (Sepolia v0.26), for test.js and platform-test.js.
   It keeps the rules the demo relies on: schema UIDs as the SchemaRegistry computes them, attester = sender,
   only the attester can revoke, a revocation is final, non-revocable schemas can't be revoked, refUID must exist.
   send() replaces the global sendEasTx (MetaMask); reader is what EAS.reader() returns. */
"use strict";

function createFakeEas(ethers, { startBlock = 12080000, startTime = 1794000000 } = {}) {
  const schemas = new Map(), atts = new Map(), logs = [];
  let block = startBlock, time = startTime, n = 0;
  const same = (a, b) => a.toLowerCase() === b.toLowerCase();
  const next = () => { block++; time += 12; n++; return { block, tx: "0x" + n.toString(16).padStart(64, "0") }; };

  function send(wallet, method, args) {
    const from = wallet.address;
    if (method === "register") {
      const [def, resolver, revocable] = args;
      const uid = ethers.solidityPackedKeccak256(["string", "address", "bool"], [def, resolver, revocable]);
      if (schemas.has(uid)) throw new Error("AlreadyExists");
      const t = next();
      schemas.set(uid, { def, revocable });
      return { hash: t.tx, block: t.block, uid };
    }
    if (method === "multiAttest") {
      const out = args[0].flatMap(({ schema, data }) => data.map((d) => send(wallet, "attest", [{ schema, data: d }])));
      return { hash: out.at(-1).hash, block: out.at(-1).block, uid: out.at(-1).uid, uids: out.map((o) => o.uid) };
    }
    const { schema, data } = args[0];
    if (method === "attest") {
      if (!schemas.has(schema)) throw new Error("InvalidSchema");
      if (data.revocable && !schemas.get(schema).revocable) throw new Error("Irrevocable");
      if (data.refUID !== ethers.ZeroHash && !atts.has(data.refUID)) throw new Error("NotFound");
      const t = next();
      const uid = ethers.id(`attestation-${n}`);
      atts.set(uid, { uid, schema, time, expirationTime: 0, revocationTime: 0, refUID: data.refUID, recipient: data.recipient,
        attester: from, revocable: data.revocable, data: data.data });
      logs.push({ event: "Attested", attester: from, schema, uid, ...t });
      return { hash: t.tx, block: t.block, uid, uids: [uid] };
    }
    if (method === "revoke") {
      const a = atts.get(data.uid);
      if (!a || a.schema !== schema) throw new Error("NotFound");
      if (!same(a.attester, from)) throw new Error("AccessDenied");
      if (!a.revocable) throw new Error("Irrevocable");
      if (a.revocationTime) throw new Error("AlreadyRevoked");
      const t = next();
      a.revocationTime = time;
      logs.push({ event: "Revoked", attester: a.attester, schema, uid: a.uid, ...t });
      return { hash: t.tx, block: t.block, uid: null };
    }
    throw new Error("unknown method " + method);
  }

  const find = (event) => async (attester, schema, from) => logs
    .filter((l) => l.event === event && same(l.attester, attester) && l.schema === schema && l.block >= from)
    .map(({ uid, block: b, tx }) => ({ uid, block: b, tx }));
  const reader = {
    schemaExists: async (uid) => schemas.has(uid),
    attestation: async (uid) => (atts.has(uid) ? { ...atts.get(uid) } : null),
    attested: find("Attested"),
    revoked: find("Revoked"),
    close() {},
  };
  return { send: async (w, m, a) => send(w, m, a), reader, atts, schemas, logs, startBlock };
}

module.exports = { createFakeEas };
