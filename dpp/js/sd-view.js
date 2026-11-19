/* A picture of an SD-JWT for people: the three parts in colour (issuer-signed JWT, disclosures, KB-JWT), every digest
   slot in the signed JWT linked to the disclosure that fills it (or shown locked when the holder left it out), and the
   key binding with its sd_hash check. The data comes from sdJwtAnatomy (js/sd-jwt.js); this file only draws it.
   Shared by the main page and the platform console; it brings its own styles, which work in light and dark themes. */
"use strict";

const SDV_STYLE = `
.sdv { --sdv-jwt: #2563eb; --sdv-disc: #059669; --sdv-kb: #7c3aed; --sdv-bad: #dc2626; --sdv-mute: #8888;
  border: 1px solid #8885; border-radius: 12px; padding: 12px; margin: 10px 0; font-size: 0.9rem; line-height: 1.5; min-width: 0; }
@media (prefers-color-scheme: dark) { :root:not([data-theme="light"]) .sdv { --sdv-jwt: #7aa7ff; --sdv-disc: #4fd1a5; --sdv-kb: #b79cff; --sdv-bad: #f87171; } }
:root[data-theme="dark"] .sdv { --sdv-jwt: #7aa7ff; --sdv-disc: #4fd1a5; --sdv-kb: #b79cff; --sdv-bad: #f87171; }
.sdv-head { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 8px; margin-bottom: 8px; }
.sdv-head strong { margin-right: 4px; }
.sdv-pill { font-size: 0.78rem; padding: 1px 9px; border-radius: 99px; border: 1px solid currentColor; white-space: nowrap; }
.sdv-pill.disc { color: var(--sdv-disc); } .sdv-pill.hide { color: inherit; opacity: .7; }
.sdv-pill.kb { color: var(--sdv-kb); } .sdv-pill.bad { color: var(--sdv-bad); }
.sdv-note { opacity: .8; margin: 0 0 8px; font-size: 0.85rem; }
.sdv-strip { display: flex; gap: 2px; align-items: stretch; margin: 0 0 4px; font: 600 0.72rem ui-monospace, monospace; min-width: 0; }
.sdv-strip span { border-radius: 4px; padding: 4px 6px; color: #fff; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; min-width: 26px; }
.sdv-strip .t { flex: 0 0 auto; background: none; color: inherit; opacity: .55; padding: 4px 0; min-width: 0; }
.sdv-strip .jwt { background: var(--sdv-jwt); } .sdv-strip .disc { background: var(--sdv-disc); } .sdv-strip .kb { background: var(--sdv-kb); }
.sdv-strip .none { background: none; color: inherit; border: 1px dashed #8888; opacity: .7; }
.sdv-legend { font-size: 0.75rem; opacity: .7; margin: 0 0 10px; }
.sdv-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 10px; }
.sdv-part { border-radius: 10px; padding: 8px 10px; border: 1px solid; min-width: 0; }
.sdv-part > h5 { margin: 0 0 6px; font-size: 0.9rem; }
.sdv-part.jwt { border-color: color-mix(in srgb, var(--sdv-jwt) 45%, transparent); background: color-mix(in srgb, var(--sdv-jwt) 7%, transparent); }
.sdv-part.jwt > h5 { color: var(--sdv-jwt); }
.sdv-part.disc { border-color: color-mix(in srgb, var(--sdv-disc) 45%, transparent); background: color-mix(in srgb, var(--sdv-disc) 7%, transparent); }
.sdv-part.disc > h5 { color: var(--sdv-disc); }
.sdv-part.kb { border-color: color-mix(in srgb, var(--sdv-kb) 45%, transparent); background: color-mix(in srgb, var(--sdv-kb) 7%, transparent); }
.sdv-part.kb > h5 { color: var(--sdv-kb); }
.sdv-sub { font-size: 0.75rem; letter-spacing: .04em; opacity: .7; margin: 8px 0 3px; }
.sdv-kv { display: grid; grid-template-columns: max-content 1fr; gap: 1px 10px; margin: 0; }
.sdv-kv dt { opacity: .7; } .sdv-kv dd { margin: 0; overflow-wrap: anywhere; min-width: 0; }
.sdv code, .sdv .m { font: 0.78rem ui-monospace, monospace; overflow-wrap: anywhere; }
.sdv-slot, .sdv-disc { display: flex; gap: 8px; align-items: flex-start; padding: 4px 6px; border-radius: 6px; margin: 2px 0; transition: background .15s; }
.sdv-slot.on { background: color-mix(in srgb, var(--sdv-disc) 13%, transparent); }
.sdv-slot.off { opacity: .6; }
.sdv-slot.lit, .sdv-disc.lit { background: color-mix(in srgb, var(--sdv-disc) 30%, transparent); opacity: 1; }
.sdv-num { flex: 0 0 auto; font: 700 0.72rem ui-monospace, monospace; border-radius: 99px; padding: 1px 7px; background: var(--sdv-disc); color: #fff; }
.sdv-num.lock { background: #8886; }
.sdv-num.bad { background: var(--sdv-bad); }
.sdv-slot > div, .sdv-disc > div { min-width: 0; flex: 1; }
.sdv-triple { display: flex; flex-wrap: wrap; gap: 4px; align-items: center; }
.sdv-triple span { border: 1px solid #8886; border-radius: 5px; padding: 0 6px; font: 0.78rem ui-monospace, monospace; overflow-wrap: anywhere; max-width: 100%; }
.sdv-triple .k { font-weight: 700; }
.sdv-arrow { font-size: 0.78rem; opacity: .8; }
.sdv-ok { color: var(--sdv-disc); font-weight: 600; } .sdv-bad { color: var(--sdv-bad); font-weight: 600; }
.sdv-group { border-left: 2px solid #8885; padding-left: 8px; margin: 4px 0; }
`;

function sdvStyle() {
  if (document.getElementById("sdv-style")) return;
  const s = document.createElement("style");
  s.id = "sdv-style";
  s.textContent = SDV_STYLE;
  document.head.append(s);
}

/* Tiny DOM builder: el("div.a.b", { title }, child, "text", …) */
function sdvEl(tag, attrs, ...kids) {
  const [name, ...classes] = tag.split(".");
  const e = document.createElement(name);
  if (classes.length) e.className = classes.join(" ");
  if (attrs && (typeof attrs !== "object" || attrs instanceof Node || Array.isArray(attrs))) kids.unshift(attrs);
  else Object.entries(attrs ?? {}).forEach(([k, v]) => (k === "data" ? Object.assign(e.dataset, v) : e.setAttribute(k, v)));
  for (const k of kids.flat()) if (k !== null && k !== undefined && k !== false) e.append(k instanceof Node ? k : String(k));
  return e;
}

const sdvShort = (s, n = 10) => (String(s).length > n + 1 ? String(s).slice(0, n) + "…" : String(s));
/* Long identifiers (DIDs, key ids) shortened in the middle; the full text stays in the tooltip */
const sdvId = (s) => {
  const t = String(s);
  if (t.length <= 52) return sdvEl("code", t);
  const short = t.replace(/z6Mk[1-9A-HJ-NP-Za-km-z]{40,}/g, (m) => m.slice(0, 9) + "…" + m.slice(-5));
  return sdvEl("code", { title: t }, short.length <= 60 ? short : short.slice(0, 34) + "…" + short.slice(-16));
};
const sdvTime = (sec) => (typeof sec === "number" ? new Date(sec * 1000).toLocaleString("zh-TW", { hour12: false }) : String(sec));
/* A disclosed value as text: DPP fields are { label, value, unit }, everything else is shown as JSON */
function sdvValue(v) {
  if (v && typeof v === "object" && "label" in v && "value" in v) return `${v.value}${v.unit ? " " + v.unit : ""}`;
  const s = typeof v === "string" ? v : JSON.stringify(v);
  return s.length > 90 ? s.slice(0, 90) + "…" : s;
}
const SDV_FIXED = [
  ["iss", "發證者"], ["vct", "憑證類型"], ["sub", "主體"], ["cnf", "持有人金鑰"], ["iat", "簽發時間"], ["nbf", "生效"], ["exp", "到期"],
  ["jti", "憑證 id"], ["credentialStatus", "狀態清單"], ["passport", "所屬護照"], ["_sd_alg", "摘要演算法"],
];

/* Render the anatomy of `compact` into `container`. opts: title, note, labels ({ claim: 中文名 }), groups ({ path: 中文名 }),
   noKb (what to say when there is no KB-JWT) */
async function sdViewRender(container, compact, { title = "SD-JWT 結構", note, labels = {}, groups = {}, noKb } = {}) {
  sdvStyle();
  let a;
  try {
    a = await sdJwtAnatomy(compact);
  } catch (e) {
    container.replaceChildren(sdvEl("p.sdv-bad", "無法解析這份 SD-JWT：" + e.message));
    return null;
  }
  const label = (d) => (d.value && typeof d.value === "object" && "label" in d.value ? d.value.label : labels[d.name] ?? d.name ?? "（陣列元素）");
  const filled = a.slots.filter((s) => s.disclosure);
  const hidden = a.slots.length - filled.length;
  const strays = a.disclosures.filter((d) => !d.matched);
  const num = new Map(a.disclosures.map((d, i) => [d, i + 1]));

  // Header pills: what a verifier gets out of this
  const head = sdvEl("div.sdv-head", sdvEl("strong", title),
    sdvEl("span.sdv-pill.disc", `揭露 ${filled.length}／${a.slots.length} 個欄位`),
    hidden ? sdvEl("span.sdv-pill.hide", `🔒 ${hidden} 個只剩摘要`) : null,
    a.kb ? sdvEl(`span.sdv-pill.${a.kb.sdHashOk ? "kb" : "bad"}`, a.kb.sdHashOk ? "KB-JWT：持有人綁定 ✓" : "KB-JWT 的 sd_hash 不符 ✗") : sdvEl("span.sdv-pill.hide", "沒有 KB-JWT"),
    strays.length ? sdvEl("span.sdv-pill.bad", `${strays.length} 個揭露對不上摘要 ✗`) : null);

  // The compact string as coloured segments, roughly to scale
  const seg = (cls, text, len, tip) => sdvEl(`span.${cls}`, { title: tip, style: `flex: ${Math.max(1, Math.sqrt(len))} 1 0` }, text);
  const tilde = () => sdvEl("span.t", "~");
  const strip = sdvEl("div.sdv-strip",
    seg("jwt", "① 發證者 JWT", a.lengths.jwt, `${a.lengths.jwt} 字元：header.payload.簽章`),
    a.disclosures.flatMap((d, i) => [tilde(), seg("disc", `② #${i + 1} ${d.matched ? label(d) : "?"}`, a.lengths.disclosures[i], `${a.lengths.disclosures[i]} 字元：base64url([salt, 欄位, 值])`)]),
    tilde(),
    a.kb ? seg("kb", "③ KB-JWT", a.lengths.kb, `${a.lengths.kb} 字元：持有人簽的 JWT`) : seg("none", "（③ 空）", 8, "最後一個 ~ 後面沒有 KB-JWT"));
  const legend = sdvEl("p.sdv-legend", `格式：發證者 JWT ~ 揭露 ~ … ~ KB-JWT，共 ${String(compact).trim().length} 字元。滑過摘要或揭露，會標出對應的另一邊。`);

  // ① The issuer-signed JWT: claims every verifier sees, then the digest slots grouped by where they sit
  const fixed = sdvEl("dl.sdv-kv");
  const add = (k, v) => fixed.append(sdvEl("dt", k), sdvEl("dd", v));
  add("簽章", sdvEl("span", `${a.header.alg} · typ ${a.header.typ ?? "?"} · kid `, sdvId(a.header.kid ?? "（無）")));
  for (const [k, name] of SDV_FIXED) {
    const v = a.payload[k];
    if (v === undefined) continue;
    if (k === "cnf") add(name, sdvId(v.kid ?? JSON.stringify(v)));
    else if (k === "credentialStatus") add(name, [].concat(v).map((e) => e.statusPurpose ?? e.type).join("、"));
    else if (["iat", "nbf", "exp"].includes(k)) add(name, sdvTime(v));
    else add(name, sdvId(typeof v === "string" ? v : JSON.stringify(v)));
  }
  const byPath = new Map();
  for (const s of a.slots) byPath.set(s.path, [...(byPath.get(s.path) ?? []), s]);
  const slotsBox = sdvEl("div");
  for (const [path, list] of byPath) {
    const rows = list.map((s) => {
      const d = s.disclosure;
      return d
        ? sdvEl("div.sdv-slot.on", { data: { dg: s.digest } }, sdvEl("span.sdv-num", `#${num.get(d)}`),
          sdvEl("div", sdvEl("code", sdvShort(s.digest, 14)), " ← ", sdvEl("b", label(d)), "＝", sdvValue(d.value)))
        : sdvEl("div.sdv-slot.off", { data: { dg: s.digest } }, sdvEl("span.sdv-num.lock", "🔒"),
          sdvEl("div", sdvEl("code", sdvShort(s.digest, 14)), " 沒有揭露：看不出是哪個欄位、值是什麼"));
    });
    const name = groups[path] ?? (path ? path : "主體欄位");
    slotsBox.append(path ? sdvEl("div.sdv-group", sdvEl("div.sdv-sub", `${name}（${path}._sd）`), rows)
      : sdvEl("div", sdvEl("div.sdv-sub", `${name}（_sd，${list.length} 個摘要）`), rows));
  }
  const p1 = sdvEl("section.sdv-part.jwt", sdvEl("h5", "① 發證者簽的 JWT（驗證者一定看得到）"), fixed,
    sdvEl("div.sdv-sub", "可選擇性揭露的欄位：JWT 裡只有它們的 SHA-256 摘要"), slotsBox.childNodes.length ? slotsBox : sdvEl("p", "（沒有）"));

  // ② Disclosures: decoded, hashed, matched
  const p2 = sdvEl("section.sdv-part.disc", sdvEl("h5", `② 揭露（附上 ${a.disclosures.length} 個）`),
    a.disclosures.length ? a.disclosures.map((d) => sdvEl(`div.sdv-disc`, { data: { dg: d.digest } },
      sdvEl(`span.sdv-num${d.matched ? "" : ".bad"}`, `#${num.get(d)}`),
      sdvEl("div",
        d.malformed ? sdvEl("span.sdv-bad", "格式錯誤：不是 [salt, 欄位, 值]")
          : sdvEl("div.sdv-triple", "[", sdvEl("span", { title: "隨機 salt：讓別人無法用猜的算出相同摘要" }, sdvShort(d.salt, 8)),
            d.name !== null ? sdvEl("span.k", d.name) : null, sdvEl("span", sdvValue(d.value)), "]"),
        sdvEl("div.sdv-arrow", "SHA-256 → ", sdvEl("code", sdvShort(d.digest, 14)), " ",
          d.matched ? sdvEl("span.sdv-ok", `✓ 在 ${d.path.includes(".") ? d.path.slice(0, d.path.lastIndexOf(".")) + "._sd" : "_sd"} 裡`)
            : sdvEl("span.sdv-bad", "✗ 簽過的 JWT 裡沒有這個摘要（偽造或不屬於這張）")))))
      : sdvEl("p", "沒有附上任何揭露：驗證者只看得到 ① 的固定欄位。"));

  // ③ Key binding
  const kbBox = a.kb ? (() => {
    const kv = sdvEl("dl.sdv-kv");
    const p = a.kb.payload ?? {};
    const addk = (k, v) => kv.append(sdvEl("dt", k), sdvEl("dd", v));
    addk("簽章", sdvEl("span", `${a.kb.header?.alg ?? "?"} · typ ${a.kb.header?.typ ?? "?"}，用 ① 的 cnf 金鑰驗`));
    addk("aud 受眾", sdvId(p.aud ?? "（無）"));
    addk("nonce", sdvEl("code", sdvShort(p.nonce ?? "（無）", 22)));
    if (p.iat) addk("iat", sdvTime(p.iat));
    addk("sd_hash", sdvEl("span", sdvEl("code", sdvShort(p.sd_hash ?? "（無）", 14)), " ",
      a.kb.sdHashOk ? sdvEl("span.sdv-ok", "✓ = SHA-256(① ~ ② ~)") : sdvEl("span.sdv-bad", `✗ 實際內容算出 ${sdvShort(a.kb.sdHash ?? "?", 10)}：出示後被增減或修改`)));
    return sdvEl("div", kv, sdvEl("p.sdv-note", "nonce 和 aud 綁住這一次的請求，所以不能重送、也不能轉交給別的驗證者；sd_hash 綁住 ① 和 ② 的內容，事後加減揭露都會被發現。"));
  })() : sdvEl("p", noKb ?? "沒有 KB-JWT。這是持有人保管的版本：出示給驗證者時，持有人才用自己的金鑰簽一個 KB-JWT，帶上驗證者的 nonce 與受眾。");
  const p3 = sdvEl("section.sdv-part.kb", sdvEl("h5", "③ KB-JWT（持有人綁定）"), kbBox);

  const root = sdvEl("div.sdv", head, note ? sdvEl("p.sdv-note", note) : null, strip, legend, sdvEl("div.sdv-grid", p1, p2, p3));
  // Hover a digest or a disclosure: light up both ends of the link
  const light = (dg, on) => root.querySelectorAll("[data-dg]").forEach((x) => x.dataset.dg === dg && x.classList.toggle("lit", on));
  root.addEventListener("mouseover", (e) => { const t = e.target.closest("[data-dg]"); if (t) light(t.dataset.dg, true); });
  root.addEventListener("mouseout", (e) => { const t = e.target.closest("[data-dg]"); if (t) light(t.dataset.dg, false); });
  container.replaceChildren(root);
  return a;
}
