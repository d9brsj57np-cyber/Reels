// callsheet episode alerts: checks TMDB once a day and sends a push for shows with a new episode
const APP = "https://d9brsj57np-cyber.github.io";
const HOUR = 9, ZONE = "America/Los_Angeles";
const enc = new TextEncoder();
const b64 = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const un64 = s => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
const join = (...a) => { const out = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { out.set(x, i); i += x.length; } return out; };

// The push signing key is made here on first use and never leaves Cloudflare
async function vapid(env) {
  let v = await env.STORE.get("vapid", "json");
  if (!v) {
    const k = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]);
    v = { pub: b64(await crypto.subtle.exportKey("raw", k.publicKey)), priv: await crypto.subtle.exportKey("jwk", k.privateKey) };
    await env.STORE.put("vapid", JSON.stringify(v));
  }
  return v;
}
async function hkdf(salt, ikm, info, len) {
  const k = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info }, k, len * 8));
}
// Web Push message encryption (RFC 8291, aes128gcm)
export async function seal(keys, text) {
  const theirs = un64(keys.p256dh), auth = un64(keys.auth), salt = crypto.getRandomValues(new Uint8Array(16));
  const mine = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const pub = new Uint8Array(await crypto.subtle.exportKey("raw", mine.publicKey));
  const peer = await crypto.subtle.importKey("raw", theirs, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: peer }, mine.privateKey, 256));
  const ikm = await hkdf(auth, shared, join(enc.encode("WebPush: info\0"), theirs, pub), 32);
  const cek = await hkdf(salt, ikm, enc.encode("Content-Encoding: aes128gcm\0"), 16);
  const nonce = await hkdf(salt, ikm, enc.encode("Content-Encoding: nonce\0"), 12);
  const key = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["encrypt"]);
  const data = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, key, join(enc.encode(text), new Uint8Array([2]))));
  return join(salt, new Uint8Array([0, 0, 16, 0, pub.length]), pub, data);
}
async function push(env, sub, message) {
  const v = await vapid(env);
  const part = o => b64(enc.encode(JSON.stringify(o)));
  const head = part({ typ: "JWT", alg: "ES256" }) + "." + part({ aud: new URL(sub.endpoint).origin, exp: Math.floor(Date.now() / 1000) + 43200, sub: APP });
  const key = await crypto.subtle.importKey("jwk", v.priv, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const sig = b64(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, enc.encode(head)));
  return fetch(sub.endpoint, { method: "POST", headers: { Authorization: `vapid t=${head}.${sig}, k=${v.pub}`, "Content-Encoding": "aes128gcm", "Content-Type": "application/octet-stream", TTL: "43200", Urgency: "normal" }, body: await seal(sub.keys, JSON.stringify(message)) });
}
const clean = s => String(s || "").trim();
async function tmdb(env, path) {
  const key = clean(env.TMDB_KEY), bearer = key.length > 50 || key.includes(".");
  const res = await fetch(`https://api.themoviedb.org/3${path}${bearer ? "" : "?api_key=" + encodeURIComponent(key)}`, bearer ? { headers: { Authorization: `Bearer ${key}` } } : {});
  return res.ok ? res.json() : null;
}
export async function check(env, today) {
  const data = await env.STORE.get("phone", "json");
  if (!data || !env.TMDB_KEY) return 0;
  const found = [];
  for (const show of data.shows) {
    const d = await tmdb(env, `/tv/${show.id}`);
    const eps = d ? [d.last_episode_to_air, d.next_episode_to_air].filter(e => e && e.air_date === today) : [];
    if (eps.length) found.push({ show, ep: eps[0] });
  }
  // One notification each, a few at most; anything past that shares the last one
  const list = found.slice(0, 4).map(({ show, ep }) => ({ title: show.name, body: `New episode today · S${ep.season_number} E${ep.episode_number}`, open: `${show.id}.${ep.season_number}.${ep.episode_number}` }));
  if (found.length > 4) list[3] = { title: "More new episodes today", body: found.slice(3).map(f => f.show.name).join(", "), open: "" };
  for (const m of list) {
    const res = await push(env, data.sub, m);
    if (res.status === 404 || res.status === 410) { await env.STORE.delete("phone"); break; }
  }
  return list.length;
}
export default {
  async fetch(request, env) {
    const cors = { "Access-Control-Allow-Origin": APP, "Access-Control-Allow-Headers": "Authorization, Content-Type", "Access-Control-Allow-Methods": "GET, POST, DELETE" };
    const reply = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { ...cors, "Content-Type": "application/json" } });
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
    const path = new URL(request.url).pathname;
    if (path === "/key") return reply({ key: (await vapid(env)).pub, ready: !!env.TMDB_KEY });
    // Only someone holding the same TMDB key as this Worker may register a phone
    if (!env.TMDB_KEY) return reply({ error: "setup" }, 503);
    if (request.headers.get("Authorization") !== `Bearer ${clean(env.TMDB_KEY)}`) return reply({ error: "key" }, 401);
    if (request.method === "DELETE") { await env.STORE.delete("phone"); return reply({ ok: true }); }
    if (path === "/phone" && request.method === "POST") {
      const b = await request.json().catch(() => null);
      let host = "";
      try { host = new URL(b.sub.endpoint).hostname; } catch {}
      if (!host.endsWith(".push.apple.com") && host !== "fcm.googleapis.com") return reply({ error: "subscription" }, 400);
      const shows = (b.shows || []).slice(0, 40).filter(s => Number(s.id)).map(s => ({ id: Number(s.id), name: String(s.name).slice(0, 80) }));
      const data = JSON.stringify({ sub: { endpoint: b.sub.endpoint, keys: b.sub.keys }, shows });
      if (data !== await env.STORE.get("phone")) await env.STORE.put("phone", data);
      if (b.hello) await push(env, b.sub, { title: "callsheet", body: "Episode alerts are on.", open: "" });
      return reply({ ok: true, shows: shows.length });
    }
    return reply({ error: "not found" }, 404);
  },
  async scheduled(event, env) {
    const at = new Date(event.scheduledTime);
    // Two cron times cover daylight saving; only the one that lands on HOUR runs
    if (Number(new Intl.DateTimeFormat("en-US", { timeZone: ZONE, hour: "numeric", hourCycle: "h23" }).format(at)) !== HOUR) return;
    await check(env, new Intl.DateTimeFormat("en-CA", { timeZone: ZONE }).format(at));
  }
};
