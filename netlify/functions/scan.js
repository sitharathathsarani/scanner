// Single-site privacy scan. Free Netlify plan kills functions at 10s, so every fetch has a 3.5s timeout.
const dns = require("dns").promises, net = require("net"), crypto = require("crypto");
const UA = "Mozilla/5.0 (compatible; PrivacyScan/0.2)", T = 3500, W = { high: 3, medium: 2, low: 1 };

function privateIp(ip) {
  if (net.isIPv6(ip)) return ip === "::1" || /^(fc|fd|fe80)/i.test(ip) || ip.startsWith("::ffff:127.");
  const [a, b] = ip.split(".").map(Number);
  return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127);
}
async function guard(url) {                       // SSRF guard: public http(s) hosts only
  const u = new URL(url);
  if (!["http:", "https:"].includes(u.protocol)) throw new Error("Only http(s) URLs are allowed");
  if (process.env.ALLOW_PRIVATE === "1") return; // local testing only
  const addrs = await dns.lookup(u.hostname, { all: true });
  if (addrs.some(a => privateIp(a.address))) throw new Error("Private/internal addresses are blocked");
}
async function get(url) {                          // manual redirects so every hop is checked
  for (let i = 0; i < 5; i++) {
    await guard(url);
    const ctl = new AbortController(), t = setTimeout(() => ctl.abort(), T);
    try {
      const r = await fetch(url, { headers: { "user-agent": UA }, redirect: "manual", signal: ctl.signal });
      const loc = r.headers.get("location");
      if (r.status >= 300 && r.status < 400 && loc) { url = new URL(loc, url).href; continue; }
      return { r, url, text: (await r.text()).slice(0, 1500000) };
    } finally { clearTimeout(t); }
  }
  throw new Error("Too many redirects");
}

const textOf = h => h.replace(/<(script|style|noscript)[\s\S]*?<\/\1>/gi, " ").replace(/<[^>]+>/g, " ")
  .replace(/&nbsp;|&amp;/g, " ").replace(/\s+/g, " ").trim();

const P = [ // label, regex, reference, severity
  ["Identity & contact details of controller", /data controller|controller of|registered (office|address)|contact (us|our)|[\w.+-]+@[\w-]+\.[\w.]+/i, "GDPR Art.13(1)(a) | PDPA transparency", "high"],
  ["Data Protection Officer contact", /data protection officer|\bDPO\b/i, "GDPR Art.13(1)(b) | PDPA DPO", "medium"],
  ["Purposes of processing", /purposes?|why we (collect|use)|we (use|process|collect) your/i, "GDPR Art.13(1)(c) | PDPA purpose specification", "high"],
  ["Legal basis for processing", /legal basis|lawful basis|legitimate interests?|contractual necessity|legal obligation|your consent/i, "GDPR Art.6 | PDPA lawfulness", "high"],
  ["Recipients / third-party sharing", /third[- ]part(y|ies)|recipients?|service providers?|processors?|share (your )?(data|information)/i, "GDPR Art.13(1)(e) | PDPA transparency", "high"],
  ["International / cross-border transfers", /international transfers?|cross[- ]border|outside (of )?(the )?(EEA|European|Sri Lanka)|standard contractual clauses|adequacy/i, "GDPR Art.13(1)(f), Ch.V | PDPA cross-border", "medium"],
  ["Retention period", /retain|retention|how long we (keep|store)|stored for|keep (your )?(data|information) for/i, "GDPR Art.13(2)(a) | PDPA retention", "high"],
  ["Right of access", /right to access|access (to )?your (personal )?(data|information)|request a copy/i, "GDPR Art.15 | PDPA access", "high"],
  ["Right to rectification", /rectif|correct (any )?inaccura|update your (data|information)/i, "GDPR Art.16 | PDPA correction", "medium"],
  ["Right to erasure", /erasure|right to be forgotten|delete your (personal )?(data|information)|request deletion/i, "GDPR Art.17 | PDPA erasure", "high"],
  ["Right to object / restrict", /right to object|object to (the )?processing|restrict(ion)? of processing/i, "GDPR Art.18, 21 | PDPA object", "medium"],
  ["Right to data portability", /portab/i, "GDPR Art.20", "low"],
  ["Right to withdraw consent", /withdraw (your )?consent|opt[- ]out|unsubscribe/i, "GDPR Art.7(3) | PDPA withdrawal", "high"],
  ["Right to complain to regulator", /supervisory authority|lodge a complaint|data protection authority|regulator/i, "GDPR Art.13(2)(d) | PDPA Authority", "medium"],
  ["Automated decision-making / profiling", /automated decision|profiling/i, "GDPR Art.22", "low"],
  ["Children's data statement", /children|minors|under (the age of )?(13|16|18)/i, "GDPR Art.8 | PDPA child data", "low"],
  ["Cookie / tracking disclosure", /cookies?|tracking technolog|pixels?/i, "ePrivacy Art.5(3)", "medium"],
  ["Security measures mentioned", /encrypt|security measures|safeguard|protect your (data|information)/i, "GDPR Art.32 | PDPA security", "medium"],
  ["Breach notification statement", /breach|incident/i, "GDPR Art.33-34 | PDPA breach", "low"],
  ["Last-updated date", /(last )?(updated|revised|effective)[^.]{0,40}(\d{4}|\d{1,2}[/-]\d{1,2})/i, "GDPR Art.5(2) | PDPA accountability", "low"],
];
const TRACKERS = {
  "Google Analytics": ["google-analytics.com", "gtag/js"], "Google Tag Manager": ["googletagmanager.com"],
  "Meta (Facebook) Pixel": ["connect.facebook.net", "fbevents.js"], "TikTok Pixel": ["analytics.tiktok.com"],
  "LinkedIn Insight": ["snap.licdn.com"], "Hotjar": ["hotjar.com"], "Microsoft Clarity": ["clarity.ms"],
  "Google Ads / DoubleClick": ["doubleclick.net", "googleadservices.com"], "HubSpot": ["js.hs-scripts.com", "hs-analytics.net"],
};
const CMPS = { Cookiebot: ["cookiebot"], OneTrust: ["onetrust", "optanon", "cookielaw.org"], CookieYes: ["cookieyes"],
  Osano: ["osano"], Termly: ["termly.io"], Complianz: ["complianz"], Iubenda: ["iubenda"], Quantcast: ["quantcast"] };
const HDR = [["strict-transport-security", "HSTS", "medium"], ["content-security-policy", "Content-Security-Policy", "low"],
  ["x-content-type-options", "X-Content-Type-Options", "low"], ["referrer-policy", "Referrer-Policy", "low"]];

function policyUrl(html, base) {
  const c = [];
  for (const m of html.matchAll(/<a\s[^>]*?href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi)) {
    if (/^(#|javascript:|mailto:)/i.test(m[1])) continue;
    if (/privacy|data[- ]protection|personal data/i.test(textOf(m[2]) + " " + m[1])) { try { c.push(new URL(m[1], base).href); } catch {} }
  }
  c.sort((a, b) => (/privacy/i.test(b) - /privacy/i.test(a)) || a.length - b.length);
  return c[0] || null;
}

async function scan(input) {
  const url = /^https?:\/\//i.test(input) ? input : "https://" + input;
  const F = [], add = (category, title, status, severity, ref = "", detail = "") => F.push({ category, title, status, severity, ref, detail });
  const { r, url: finalUrl, text: html } = await get(url);
  const lower = html.toLowerCase(), meta = { target: url, final_url: finalUrl };

  add("Security", "Served over HTTPS", finalUrl.startsWith("https") ? "pass" : "fail", "high", "GDPR Art.32");
  for (const [h, name, sev] of HDR) add("Security", name, r.headers.has(h) ? "pass" : "fail", sev, "GDPR Art.32", r.headers.has(h) ? "" : name + " missing");

  const trackers = Object.keys(TRACKERS).filter(n => TRACKERS[n].some(s => lower.includes(s)));
  const cmps = Object.keys(CMPS).filter(n => CMPS[n].some(s => lower.includes(s)));
  const bannerWords = /accept (all )?cookies|cookie (settings|preferences)|we use cookies/.test(lower);
  const hasConsent = cmps.length > 0 || bannerWords;
  Object.assign(meta, { trackers, consent_tools: cmps });
  add("Cookies & Tracking", "Cookie consent mechanism detected", hasConsent ? "pass" : trackers.length ? "fail" : "info",
    trackers.length ? "high" : "low", "ePrivacy Art.5(3), GDPR Art.7", cmps.join(", ") || (bannerWords ? "keyword only" : "none found"));
  for (const t of trackers) add("Cookies & Tracking", "Tracker in page source: " + t, hasConsent ? "warn" : "fail", hasConsent ? "medium" : "high",
    "ePrivacy Art.5(3), GDPR Art.6/7", hasConsent ? "Verify it is blocked until consent (static scan can't confirm)." : "No consent tool found - likely loads before consent.");
  const cookies = (r.headers.getSetCookie ? r.headers.getSetCookie() : []);
  meta.cookies_set_on_load = cookies.map(c => c.split("=")[0]);
  if (cookies.length) add("Cookies & Tracking", "Cookies set on first response", "warn", "low", "ePrivacy Art.5(3)", meta.cookies_set_on_load.join(", "));
  for (const c of cookies) if (finalUrl.startsWith("https") && !/;\s*secure/i.test(c)) add("Security", `Cookie '${c.split("=")[0]}' missing Secure flag`, "fail", "low", "GDPR Art.32");

  [...html.matchAll(/<form[\s\S]*?<\/form>/gi)].forEach((m, i) => {
    const f = m[0];
    if (!/type=["']?(email|tel|password)|name=["'][^"']*(e-?mail|phone|name|address)/i.test(f)) return;
    const link = /privacy|data[- ]protection/i.test(f), box = /type=["']?checkbox/i.test(f);
    add("Forms", `Form #${i + 1} collects personal data`, link ? "pass" : "fail", "high", "GDPR Art.13 / Art.7", `privacy link in form: ${link}, consent checkbox: ${box}`);
  });

  const pu = policyUrl(html, finalUrl);
  meta.policy_url = pu;
  if (!pu) add("Privacy Policy", "Privacy policy link on homepage", "fail", "high", "GDPR Art.12-14", "No link containing 'privacy' / 'data protection' found");
  else {
    add("Privacy Policy", "Privacy policy link on homepage", "pass", "high", "GDPR Art.12-14", pu);
    try {
      const text = textOf((await get(pu)).text);
      meta.policy_words = text.split(" ").length;
      meta.policy_excerpt = text.slice(0, 6000);
      if (meta.policy_words < 300) add("Privacy Policy", "Policy length", "warn", "medium", "GDPR Art.12", `Only ${meta.policy_words} words - likely incomplete or JS-rendered`);
      for (const [label, rx, ref, sev] of P) add("Privacy Policy", label, rx.test(text) ? "pass" : "fail", sev, ref);
      if (trackers.length && !/cookies?|analytics|tracking/i.test(text)) add("Privacy Policy", "Trackers used but not disclosed in policy", "fail", "high", "GDPR Art.13(1)(e)", trackers.join(", "));
    } catch (e) { add("Privacy Policy", "Policy page reachable", "fail", "high", "", String(e.message || e)); }
  }
  const sc = F.filter(f => f.status === "pass" || f.status === "fail");
  const tot = sc.reduce((s, f) => s + W[f.severity], 0), got = sc.filter(f => f.status === "pass").reduce((s, f) => s + W[f.severity], 0);
  meta.score = tot ? Math.round(100 * got / tot) : 0;
  return { meta, findings: F };
}

exports.handler = async (event) => {
  const json = (s, o) => ({ statusCode: s, headers: { "content-type": "application/json" }, body: JSON.stringify(o) });
  const pw = process.env.APP_PASSWORD;
  if (!pw) return json(503, { error: "APP_PASSWORD is not set on the server" });
  const a = Buffer.from(event.headers["x-app-password"] || ""), b = Buffer.from(pw);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return json(401, { error: "Wrong password" });
  if (event.httpMethod !== "POST") return json(405, { error: "POST only" });
  let input;
  try { input = String(JSON.parse(event.body).url || "").trim(); if (!input) throw 0; } catch { return json(400, { error: "Send JSON like {\"url\":\"example.com\"}" }); }
  try { return json(200, await scan(input)); }
  catch (e) { return json(502, { error: String(e.name === "AbortError" ? "Site took too long to respond" : e.message || e).slice(0, 160) }); }
};
