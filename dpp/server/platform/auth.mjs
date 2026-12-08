/* Accounts for the platform backend: users with roles per tenant, login sessions, and tenant API keys.
   - Passwords: scrypt with a per-user salt; compared in constant time.
   - Sessions: random id in an HttpOnly, SameSite=Strict cookie; kept in memory (a restart logs everyone out),
     8 hours idle timeout.
   - API keys: `dpp_<org>_<random>`; only the SHA-256 is stored, the plain key is shown once.
   - Roles: viewer < editor < admin. API keys act as editor. Only admins manage members and keys.
   First start: one admin per tenant (admin@<tenant domain>) and one API key per tenant; their plain passwords and
   keys go to demo-users.local.json and api-keys.local.json in the data directory (gitignored), for the operator. */
import fs from "node:fs";
import path from "node:path";
import { scryptSync, randomBytes, timingSafeEqual, createHash } from "node:crypto";

export const ROLES = ["viewer", "editor", "admin"];
export const roleAtLeast = (role, min) => ROLES.indexOf(role) >= ROLES.indexOf(min);
const SESSION_MS = 8 * 3600 * 1000;
const sha256 = (s) => createHash("sha256").update(s).digest("hex");
const hashPassword = (password, salt = randomBytes(16).toString("base64url")) => ({ salt, hash: scryptSync(password, salt, 32).toString("base64url") });
const randomPassword = () => randomBytes(12).toString("base64url");
const fail = (status, error, description) => Object.assign(new Error(description), { status, error });

export function createAuth(dir, orgs, { demoPassword } = {}) {
  const usersFile = path.join(dir, "users.json"), keysFile = path.join(dir, "keys.json");
  const readJson = (f, fallback) => { try { return JSON.parse(fs.readFileSync(f, "utf8")); } catch { return fallback; } };
  const mergeLocal = (name, entries) => {
    if (!Object.keys(entries).length) return;
    const f = path.join(dir, name);
    fs.writeFileSync(f, JSON.stringify({ ...readJson(f, {}), ...entries }, null, 2));
  };

  let users = readJson(usersFile, []);
  let keys = readJson(keysFile, []);
  if (!Array.isArray(keys)) { // older format: { sha256(key): orgId }
    keys = Object.entries(keys).map(([hash, orgId], i) => ({ id: `k${i + 1}`, orgId, label: "預設金鑰", prefix: `dpp_${orgId}_…`, hash, createdAt: new Date().toISOString() }));
  }
  const saveUsers = () => fs.writeFileSync(usersFile, JSON.stringify(users, null, 2));
  const saveKeys = () => fs.writeFileSync(keysFile, JSON.stringify(keys, null, 2));
  const sessions = new Map();

  const newKey = (orgId, label) => {
    const key = `dpp_${orgId}_${randomBytes(24).toString("base64url")}`;
    const rec = { id: "k" + randomBytes(6).toString("hex"), orgId, label: label || "API 金鑰", prefix: key.slice(0, key.indexOf("_", 4) + 7) + "…",
      hash: sha256(key), createdAt: new Date().toISOString() };
    keys.push(rec);
    return { rec, key };
  };
  const newUser = (orgId, { email, name, role }, password = randomPassword()) => {
    email = String(email ?? "").trim().toLowerCase();
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) throw fail(400, "invalid_request", "email 格式不正確");
    if (users.some((u) => u.email === email)) throw fail(409, "conflict", "這個 email 已經有帳號");
    if (!ROLES.includes(role)) throw fail(400, "invalid_request", `角色應為 ${ROLES.join("／")}`);
    const user = { email, name: String(name ?? "").trim() || email, orgId, role, ...hashPassword(password), createdAt: new Date().toISOString() };
    users.push(user);
    return { user, password };
  };

  // First start: an admin and an API key for every tenant that has none
  const freshUsers = {}, freshKeys = {};
  for (const org of Object.values(orgs)) {
    if (!users.some((u) => u.orgId === org.id)) {
      const host = String(org.did).replace(/^did:web:/, "").split(":")[0];
      const { user, password } = newUser(org.id, { email: `admin@${host}`, name: `${org.name} 管理員`, role: "admin" }, demoPassword || randomPassword());
      freshUsers[user.email] = password;
    }
    if (!keys.some((k) => k.orgId === org.id && !k.revokedAt)) freshKeys[org.id] = newKey(org.id, "預設金鑰").key;
  }
  saveUsers();
  saveKeys();
  mergeLocal("demo-users.local.json", freshUsers);
  mergeLocal("api-keys.local.json", freshKeys);

  const publicUser = ({ email, name, orgId, role, createdAt }) => ({ email, name, orgId, role, createdAt });
  const publicKey = ({ id, label, prefix, createdAt, lastUsedAt, revokedAt }) => ({ id, label, prefix, createdAt, lastUsedAt, revokedAt });

  return {
    freshUsers, freshKeys,
    /* null when the email or password is wrong (same answer for both) */
    login(email, password) {
      const user = users.find((u) => u.email === String(email ?? "").trim().toLowerCase());
      const { hash } = hashPassword(String(password ?? ""), user?.salt ?? "no-such-user");
      if (!user || !timingSafeEqual(Buffer.from(hash), Buffer.from(user.hash))) return null;
      return this.sessionFor(user.email);
    },
    /* A session for an existing user without a password: only for the local demo switch, which api.mjs gates */
    sessionFor(email) {
      const user = users.find((u) => u.email === email);
      if (!user) return null;
      const sid = randomBytes(32).toString("base64url");
      sessions.set(sid, { email: user.email, expires: Date.now() + SESSION_MS });
      return { sid, user: publicUser(user) };
    },
    /* Demo accounts: the emails listed in demo-users.local.json that still have an account (passwords never leave) */
    demoAccounts() {
      const listed = Object.keys(readJson(path.join(dir, "demo-users.local.json"), {}));
      return users.filter((u) => listed.includes(u.email)).map(publicUser);
    },
    /* Demo API keys: the plain keys in api-keys.local.json that are still valid, as { orgId: key }; local demo only */
    demoKeys() {
      const listed = readJson(path.join(dir, "api-keys.local.json"), {});
      return Object.fromEntries(Object.entries(listed).filter(([orgId, key]) =>
        typeof key === "string" && keys.some((k) => !k.revokedAt && k.orgId === orgId && k.hash === sha256(key))));
    },
    /* The principal behind a session id, sliding its expiry; null when unknown or expired */
    session(sid) {
      const s = sid && sessions.get(sid);
      if (!s) return null;
      const user = users.find((u) => u.email === s.email);
      if (!user || Date.now() > s.expires) { sessions.delete(sid); return null; }
      s.expires = Date.now() + SESSION_MS;
      return { via: "session", orgId: user.orgId, role: user.role, user: publicUser(user) };
    },
    logout(sid) { sessions.delete(sid); },
    apiKey(key) {
      const rec = key && keys.find((k) => !k.revokedAt && k.hash === sha256(key));
      if (!rec) return null;
      rec.lastUsedAt = new Date().toISOString();
      return { via: "key", orgId: rec.orgId, role: "editor", keyId: rec.id };
    },
    changePassword(email, current, next) {
      const user = users.find((u) => u.email === email);
      if (!user || !this.verifyPassword(user, current)) throw fail(403, "forbidden", "目前的密碼不正確");
      if (String(next ?? "").length < 10) throw fail(400, "invalid_request", "新密碼至少 10 個字元");
      Object.assign(user, hashPassword(next));
      saveUsers();
      for (const [sid, s] of sessions) if (s.email === email) sessions.delete(sid); // log out other sessions
    },
    verifyPassword(user, password) {
      const { hash } = hashPassword(String(password ?? ""), user.salt);
      return timingSafeEqual(Buffer.from(hash), Buffer.from(user.hash));
    },
    members: (orgId) => users.filter((u) => u.orgId === orgId).map(publicUser),
    addMember(orgId, body) {
      const { user, password } = newUser(orgId, body ?? {});
      saveUsers();
      return { member: publicUser(user), password };
    },
    removeMember(orgId, email, byEmail) {
      const user = users.find((u) => u.email === email && u.orgId === orgId);
      if (!user) throw fail(404, "not_found", "找不到這個成員");
      if (email === byEmail) throw fail(400, "invalid_request", "不能移除自己");
      if (user.role === "admin" && users.filter((u) => u.orgId === orgId && u.role === "admin").length === 1) throw fail(400, "invalid_request", "至少要保留一位管理員");
      users = users.filter((u) => u !== user);
      for (const [sid, s] of sessions) if (s.email === email) sessions.delete(sid);
      saveUsers();
    },
    keys: (orgId) => keys.filter((k) => k.orgId === orgId).map(publicKey),
    createKey(orgId, label) {
      const { rec, key } = newKey(orgId, label);
      saveKeys();
      return { apiKey: publicKey(rec), key };
    },
    revokeKey(orgId, id) {
      const rec = keys.find((k) => k.id === id && k.orgId === orgId);
      if (!rec) throw fail(404, "not_found", "找不到這把金鑰");
      rec.revokedAt ??= new Date().toISOString();
      saveKeys();
      return publicKey(rec);
    },
    flush: saveKeys, // persists lastUsedAt
  };
}
