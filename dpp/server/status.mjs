/* IETF Token Status List (draft-ietf-oauth-status-list) for the issued SD-JWT VCs, the status mechanism of the
   EUDI wallet ecosystem. Each credential carries status.status_list { idx, uri }; the list at `uri` is a JWT
   (typ statuslist+jwt) signed by the issuer, holding 2 bits per credential: 0 valid, 1 invalid (revoked),
   2 suspended. Encoding comes from @owf/token-status-list, the library @sd-jwt/sd-jwt-vc uses to check status.
   State is saved in keyDir (gitignored), so a restart keeps revocations for credentials already in wallets. */
import fs from "node:fs";
import path from "node:path";
import { randomInt } from "node:crypto";
import { StatusList, StatusType, createHeaderAndPayload } from "@owf/token-status-list";
import { SignJWT } from "jose";

const SIZE = 131072; // like the W3C list: a random index among many says little about how many credentials exist
const TTL_S = 300;   // verifiers may cache the list this long (ttl claim); the token is re-signed on every change
export const STATUS_NAMES = { valid: StatusType.Valid, revoked: StatusType.Invalid, suspended: StatusType.Suspended };
const nameOf = (s) => Object.keys(STATUS_NAMES).find((k) => STATUS_NAMES[k] === s) ?? `0x${s.toString(16)}`;

export function createStatusList({ publicUrl, issuerId, serverKey, keyDir }) {
  const uri = `${publicUrl}/status/iso-certificates`;
  const file = path.join(keyDir, "status-list.json");
  let state = { used: [], statuses: {} }; // statuses: idx → non-zero status
  try { state = JSON.parse(fs.readFileSync(file, "utf8")); } catch { /* first run */ }
  const used = new Set(state.used);
  const save = () => fs.writeFileSync(file, JSON.stringify({ used: [...used], statuses: state.statuses }));
  let cached = null;

  return {
    uri,
    /* Random unused index, so neighbouring credentials can't be linked by position */
    allocate() {
      let idx;
      do idx = randomInt(SIZE); while (used.has(idx));
      used.add(idx);
      save();
      return idx;
    },
    get: (idx) => nameOf(state.statuses[idx] ?? StatusType.Valid),
    /* Revoking is final; suspending can be lifted */
    set(idx, name) {
      if (!used.has(idx)) throw Object.assign(new Error("這個 index 沒有發出過憑證"), { status: 404 });
      if (!(name in STATUS_NAMES)) throw Object.assign(new Error(`狀態應為 ${Object.keys(STATUS_NAMES).join("／")}`), { status: 400 });
      const current = this.get(idx);
      if (current === "revoked") throw Object.assign(new Error("已撤銷的憑證無法恢復或暫停"), { status: 409 });
      if (current === name) throw Object.assign(new Error(`已經是 ${name}`), { status: 409 });
      if (name === "valid") delete state.statuses[idx];
      else state.statuses[idx] = STATUS_NAMES[name];
      save();
      cached = null;
    },
    /* GET <uri>: the signed Status List Token */
    async token() {
      const now = Math.floor(Date.now() / 1000);
      if (cached && now - cached.iat < TTL_S / 2) return cached.jwt;
      const list = new StatusList(new Array(SIZE).fill(0), 2);
      for (const [idx, s] of Object.entries(state.statuses)) list.setStatus(Number(idx), s);
      const { header, payload } = createHeaderAndPayload(list,
        { iss: issuerId, sub: uri, iat: now, exp: now + 3600, ttl: TTL_S },
        { alg: "ES256", typ: "statuslist+jwt", kid: serverKey.kid, x5c: [serverKey.certDerB64] });
      const jwt = await new SignJWT(payload).setProtectedHeader(header).sign(serverKey.privateKey);
      cached = { jwt, iat: now };
      return jwt;
    },
  };
}
