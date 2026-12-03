// Prometheus proxy — Cloudflare Worker backend.
//
// Deploy:
//   1. npm i -g wrangler && wrangler login
//   2. wrangler init --yes  (or paste this file as src/index.js)
//   3. wrangler deploy
//   4. Copy the workers.dev URL into config.js as WORKER_URL on the Pages site.
//
// Open proxy mode: every http(s) host is accepted. Watch your Workers
// usage dashboard: an open relay can burn through the free request quota
// fast if someone else finds the URL. Re-add a host check any time.

const HOP_HEADERS = new Set([
  "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
  "te", "trailers", "transfer-encoding", "upgrade",
]);
const STRIP_REQ = new Set(["host", "origin", "referer", "cf-connecting-ip", "x-forwarded-for", "x-forwarded-proto", "cf-ray", "cf-visitor"]);
const STRIP_RES = new Set([
  "content-security-policy", "content-security-policy-report-only",
  "x-frame-options", "report-to", "nel",
  "cross-origin-opener-policy", "cross-origin-embedder-policy",
  "cross-origin-resource-policy", "permissions-policy",
]);

// --- Host-scoped proxied cookie jar & Google OAuth 2.0 session helpers ---
const YT_OAUTH_SCOPE = "openid email profile https://www.googleapis.com/auth/youtube.readonly";

function parseCookies(cookieHeader) {
  const map = new Map();
  if (!cookieHeader) return map;
  for (const part of cookieHeader.split(";")) {
    const eq = part.indexOf("=");
    if (eq < 1) continue;
    const k = part.slice(0, eq).trim();
    const v = part.slice(eq + 1).trim();
    if (k) map.set(k, v);
  }
  return map;
}

function cookieHostKey(hostname) {
  let h = (hostname || "").toLowerCase();
  if (h === "youtu.be" || h === "youtube.com" || h.endsWith(".youtube.com")) return "youtube_com";
  if (h === "accounts.google.com" || h.endsWith(".accounts.google.com")) return "accounts_google_com";
  h = h.replace(/^www\./, "").replace(/[^a-z0-9]/g, "_");
  return h.slice(0, 48) || "site";
}

function buildUpstreamCookieHeader(request, targetHostname) {
  const cookies = parseCookies(request.headers.get("Cookie") || "");
  const prefix = "pck_" + cookieHostKey(targetHostname) + "__";
  const pairs = [];
  let hasSocs = false;
  let hasConsent = false;
  for (const [k0, v] of cookies) {
    let k = k0;
    if (!k.startsWith(prefix)) continue;
    const rawName = k.slice(prefix.length).replace(/^_+/, "");
    if (!rawName) continue;
    const ln = rawName.toLowerCase();
    if (ln === "socs") hasSocs = true;
    if (ln === "consent") hasConsent = true;
    pairs.push(rawName + "=" + v);
  }
  if (isYouTubeHost(targetHostname)) {
    if (!hasSocs) pairs.push("SOCS=CAESHAgBEhJnd3NfMjAyMzA4MTAtMF9SQzIaAmVuIAEaBgiA_LyaBg");
    if (!hasConsent) pairs.push("CONSENT=YES+cb");
  }
  return pairs.join("; ");
}

function getSetCookieList(headers) {
  if (typeof headers.getSetCookie === "function") {
    try { return headers.getSetCookie(); } catch (e) {}
  }
  const out = [];
  for (const [k, v] of headers) {
    if (k.toLowerCase() === "set-cookie") out.push(v);
  }
  return out;
}

function appendProxiedSetCookies(upstreamHeaders, outHeaders, targetHostname) {
  const list = getSetCookieList(upstreamHeaders);
  if (!list.length) return;
  const prefix = "pck_" + cookieHostKey(targetHostname) + "__";
  for (const raw of list) {
    const parts = raw.split(";").map((p) => p.trim()).filter(Boolean);
    if (!parts.length) continue;
    const eq = parts[0].indexOf("=");
    if (eq < 1) continue;
    const name = parts[0].slice(0, eq).trim();
    const val = parts[0].slice(eq + 1).trim();
    if (!name || name.startsWith("prometheus_") || name.startsWith("pck_")) continue;
    if (name === "__Host-GAPS" || name === "__Secure-3PSID" || name === "__Secure-3PSIDCC" || /^[A-Za-z0-9_-]+$/.test(name) && /GAPS|SID|SSID|APISID|SAPISID|HSID|SSID|NID|1P_JAR|OGPC|OGP|CONSENT|SOCS|AEC/i.test(name)) {
      const bare = name.replace(/^__Host-/, "").replace(/^__Secure-/, "");
      try { outHeaders.append("Set-Cookie", `${prefix}_${bare}=${val}; Path=/; SameSite=None; Secure`); } catch (e) {}
      continue;
    }
    const keptAttrs = [];
    for (let i = 1; i < parts.length; i++) {
      const low = parts[i].toLowerCase();
      if (low.startsWith("domain=") || low.startsWith("path=") || low.startsWith("samesite=") || low === "secure" || low === "partitioned") {
        continue;
      }
      keptAttrs.push(parts[i]);
    }
    const rewritten = `${prefix}${name}=${val}`
      + (keptAttrs.length ? `; ${keptAttrs.join("; ")}` : "")
      + "; Path=/; SameSite=None; Secure";
    try { outHeaders.append("Set-Cookie", rewritten); } catch (e) {}
  }
}

function b64uEncode(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64uDecode(str) {
  const pad = str.length % 4 ? "=".repeat(4 - (str.length % 4)) : "";
  const bin = atob(str.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function getSessionCryptoKey(env) {
  const secret = (env && (env.SESSION_SECRET || env.GOOGLE_CLIENT_SECRET)) || "";
  if (!secret) return null;
  const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode("prometheus-session-v1:" + secret));
  return crypto.subtle.importKey("raw", hash, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

async function sealSession(obj, env) {
  const key = await getSessionCryptoKey(env);
  if (!key) return null;
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plain = new TextEncoder().encode(JSON.stringify(obj));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plain));
  const combined = new Uint8Array(iv.length + ct.length);
  combined.set(iv, 0);
  combined.set(ct, iv.length);
  return b64uEncode(combined);
}

async function unsealSession(token, env) {
  if (!token) return null;
  const key = await getSessionCryptoKey(env);
  if (!key) return null;
  try {
    const raw = b64uDecode(token);
    if (raw.length < 13) return null;
    const iv = raw.slice(0, 12);
    const ct = raw.slice(12);
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ct);
    return JSON.parse(new TextDecoder().decode(plain));
  } catch (e) {
    return null;
  }
}

function corsCredHeaders(request) {
  const origin = request.headers.get("Origin");
  const h = new Headers();
  if (origin) {
    h.set("Access-Control-Allow-Origin", origin);
    h.set("Access-Control-Allow-Credentials", "true");
    h.set("Vary", "Origin");
  } else {
    h.set("Access-Control-Allow-Origin", "*");
  }
  return h;
}

function oauthConfigured(env) {
  return !!(env && env.GOOGLE_CLIENT_ID && env.GOOGLE_CLIENT_SECRET);
}

async function getActiveOAuthSession(request, env) {
  const cookies = parseCookies(request.headers.get("Cookie") || "");
  const raw = cookies.get("prometheus_session");
  if (!raw) return { session: null, refreshedCookie: null };
  const sess = await unsealSession(raw, env);
  if (!sess || !sess.access_token) return { session: null, refreshedCookie: null };
  if (sess.expires_at && Date.now() < sess.expires_at - 60000) {
    return { session: sess, refreshedCookie: null };
  }
  if (!sess.refresh_token || !oauthConfigured(env)) {
    return { session: null, refreshedCookie: null };
  }
  try {
    const body = new URLSearchParams({
      client_id: env.GOOGLE_CLIENT_ID,
      client_secret: env.GOOGLE_CLIENT_SECRET,
      refresh_token: sess.refresh_token,
      grant_type: "refresh_token",
    });
    const r = await fetch("https://oauth2.googleapis.com/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: body.toString(),
    });
    const j = await r.json();
    if (!r.ok || !j.access_token) return { session: null, refreshedCookie: null };
    const updated = {
      ...sess,
      access_token: j.access_token,
      expires_at: Date.now() + ((parseInt(j.expires_in, 10) || 3500) * 1000),
    };
    const sealed = await sealSession(updated, env);
    const cookieStr = sealed ? `prometheus_session=${sealed}; HttpOnly; Secure; SameSite=None; Path=/; Max-Age=2592000` : null;
    return { session: updated, refreshedCookie: cookieStr };
  } catch (e) {
    return { session: null, refreshedCookie: null };
  }
}

let googleCertsCache = { keys: null, ts: 0 };
async function getGoogleCerts() {
  const now = Date.now();
  if (googleCertsCache.keys && now - googleCertsCache.ts < 6 * 3600 * 1000) return googleCertsCache.keys;
  const r = await fetch("https://www.googleapis.com/oauth2/v3/certs");
  if (!r.ok) throw new Error("cert fetch failed");
  const j = await r.json();
  googleCertsCache = { keys: (j && j.keys) || [], ts: now };
  return googleCertsCache.keys;
}
async function verifyGoogleCredential(credential, expectedAud) {
  const parts = String(credential || "").split(".");
  if (parts.length !== 3) return { ok: false, error: "malformed credential" };
  let header;
  try { header = JSON.parse(new TextDecoder().decode(b64uDecode(parts[0]))); }
  catch (e) { return { ok: false, error: "bad header" }; }
  if (!header || !header.kid) return { ok: false, error: "no kid" };
  const keys = await getGoogleCerts();
  const jwk = keys.find((k) => k && k.kid === header.kid);
  if (!jwk) return { ok: false, error: "unknown key" };
  const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  const data = new TextEncoder().encode(parts[0] + "." + parts[1]);
  let sig;
  try { sig = b64uDecode(parts[2]); } catch (e) { return { ok: false, error: "bad signature encoding" }; }
  const valid = await crypto.subtle.verify({ name: "RSASSA-PKCS1-v1_5" }, key, sig, data);
  if (!valid) return { ok: false, error: "bad signature" };
  let payload;
  try { payload = JSON.parse(new TextDecoder().decode(b64uDecode(parts[1]))); }
  catch (e) { return { ok: false, error: "bad payload" }; }
  if (payload.iss !== "https://accounts.google.com" && payload.iss !== "accounts.google.com") return { ok: false, error: "bad issuer" };
  if (payload.aud !== expectedAud) return { ok: false, error: "bad audience" };
  const nowS = Math.floor(Date.now() / 1000);
  if (!payload.exp || payload.exp < nowS - 60) return { ok: false, error: "expired" };
  if (!payload.sub) return { ok: false, error: "no subject" };
  return { ok: true, payload };
}
async function getIdentitySession(request, env) {
  try {
    const cookies = parseCookies(request.headers.get("Cookie") || "");
    const raw = cookies.get("prometheus_identity");
    if (!raw) return null;
    const sess = await unsealSession(raw, env);
    if (!sess || !sess.id_token || !sess.sub) return null;
    return sess;
  } catch (e) { return null; }
}
async function handleAuthRoutes(request, url, env) {
  const p = url.pathname;
  if (p === "/auth/google") {
    if (!oauthConfigured(env)) {
      const setupHtml = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Configure Google OAuth - Prometheus</title><style>body{background:#0a0f0a;color:#c9e6c9;font-family:system-ui,sans-serif;margin:0;padding:32px;display:flex;justify-content:center}.card{max-width:560px;background:#0e160e;border:1px solid #1f5c2e;border-radius:12px;padding:24px}h1{color:#4ade80;font-size:20px;margin:0 0 12px}code{background:#162616;padding:2px 6px;border-radius:4px;word-break:break-all}ol{line-height:1.7;padding-left:20px}</style></head><body><div class="card"><h1>Google OAuth Worker Secrets Not Set</h1><p>To enable server-side Google OAuth sessions on this Worker:</p><ol><li>In Google Cloud Console, enable <strong>YouTube Data API v3</strong> and create a Web OAuth Client ID.</li><li>Add Authorized Redirect URI: <code>${escHtml(url.origin + "/auth/callback")}</code></li><li>Add Worker secrets <code>GOOGLE_CLIENT_ID</code> and <code>GOOGLE_CLIENT_SECRET</code> in Cloudflare Workers (or via <code>wrangler secret put</code>).</li></ol></div></body></html>`;
      return new Response(setupHtml, { status: 200, headers: { "content-type": "text/html; charset=utf-8" } });
    }
    const state = b64uEncode(crypto.getRandomValues(new Uint8Array(24)));
    const authUrl = new URL("https://accounts.google.com/o/oauth2/v2/auth");
    authUrl.searchParams.set("client_id", env.GOOGLE_CLIENT_ID);
    authUrl.searchParams.set("redirect_uri", url.origin + "/auth/callback");
    authUrl.searchParams.set("response_type", "code");
    authUrl.searchParams.set("scope", YT_OAUTH_SCOPE);
    authUrl.searchParams.set("access_type", "offline");
    authUrl.searchParams.set("prompt", "consent");
    authUrl.searchParams.set("state", state);
    const h = new Headers();
    h.set("Location", authUrl.toString());
    h.append("Set-Cookie", `prometheus_oauth_state=${state}; HttpOnly; Secure; SameSite=Lax; Path=/auth; Max-Age=600`);
    return new Response(null, { status: 302, headers: h });
  }

  if (p === "/auth/callback") {
    if (!oauthConfigured(env)) return new Response("OAuth not configured.", { status: 500 });
    const errParam = url.searchParams.get("error");
    const code = url.searchParams.get("code") || "";
    const state = url.searchParams.get("state") || "";
    const cookies = parseCookies(request.headers.get("Cookie") || "");
    const expectedState = cookies.get("prometheus_oauth_state") || "";
    const donePage = (ok, msg) => {
      const html = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Prometheus Sign-In</title><style>body{background:#0a0f0a;color:#c9e6c9;font-family:system-ui,sans-serif;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0;padding:24px}.card{max-width:420px;background:#0e160e;border:1px solid #1f5c2e;border-radius:12px;padding:24px;text-align:center}h1{color:${ok ? "#4ade80" : "#fca5a5"};font-size:18px;margin:0 0 8px}p{font-size:13px;color:#a9cfa9}</style></head><body><div class="card"><h1>${ok ? "Signed in to YouTube" : "Sign-in failed"}</h1><p>${escHtml(msg)}</p><script>try{if(window.opener){window.opener.postMessage({prometheus:"oauth_done",ok:${ok ? "true" : "false"},message:${safeJsonForScript(msg)}},"*");setTimeout(function(){window.close()},600);}}catch(e){}</script></div></body></html>`;
      return html;
    };
    if (errParam || !code || !state || state !== expectedState) {
      return new Response(donePage(false, errParam || "Invalid or expired OAuth state."), {
        status: 400,
        headers: { "content-type": "text/html; charset=utf-8" },
      });
    }
    try {
      const tokenRes = await fetch("https://oauth2.googleapis.com/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          code,
          client_id: env.GOOGLE_CLIENT_ID,
          client_secret: env.GOOGLE_CLIENT_SECRET,
          redirect_uri: url.origin + "/auth/callback",
          grant_type: "authorization_code",
        }).toString(),
      });
      const tok = await tokenRes.json();
      if (!tokenRes.ok || !tok.access_token) {
        return new Response(donePage(false, tok.error_description || tok.error || "Token exchange failed."), {
          status: 400,
          headers: { "content-type": "text/html; charset=utf-8" },
        });
      }
      let profile = { title: "YouTube Account", handle: "Connected via Google OAuth", avatar: "" };
      try {
        const chRes = await fetch("https://www.googleapis.com/youtube/v3/channels?part=snippet&mine=true", {
          headers: { "Authorization": "Bearer " + tok.access_token },
        });
        if (chRes.ok) {
          const chJson = await chRes.json();
          const ch = chJson && Array.isArray(chJson.items) && chJson.items[0];
          if (ch && ch.snippet) {
            profile = {
              title: ch.snippet.title || profile.title,
              handle: ch.snippet.customUrl || profile.handle,
              avatar: (ch.snippet.thumbnails && ch.snippet.thumbnails.default && ch.snippet.thumbnails.default.url) || "",
            };
          }
        }
      } catch (e) {}
      const sessObj = {
        access_token: tok.access_token,
        refresh_token: tok.refresh_token || "",
        expires_at: Date.now() + ((parseInt(tok.expires_in, 10) || 3500) * 1000),
        profile,
      };
      const sealed = await sealSession(sessObj, env);
      const h = new Headers({ "content-type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
      h.append("Set-Cookie", "prometheus_oauth_state=; HttpOnly; Secure; SameSite=Lax; Path=/auth; Max-Age=0");
      if (sealed) {
        h.append("Set-Cookie", `prometheus_session=${sealed}; HttpOnly; Secure; SameSite=None; Path=/; Max-Age=2592000`);
      }
      return new Response(donePage(true, "You can close this window and return to Prometheus."), { status: 200, headers: h });
    } catch (e) {
      return new Response(donePage(false, "OAuth callback failed."), { status: 500, headers: { "content-type": "text/html; charset=utf-8" } });
    }
  }

  if (p === "/auth/config") {
    const h = corsCredHeaders(request);
    h.set("content-type", "application/json; charset=utf-8");
    h.set("Cache-Control", "no-store");
    return new Response(JSON.stringify({
      clientId: (env && env.GOOGLE_CLIENT_ID) || "",
      configured: oauthConfigured(env),
    }), { status: 200, headers: h });
  }

  if (p === "/auth/google/credential") {
    const h = corsCredHeaders(request);
    h.set("content-type", "application/json; charset=utf-8");
    h.set("Cache-Control", "no-store");
    if (request.method !== "POST") {
      return new Response(JSON.stringify({ error: "POST required." }), { status: 405, headers: h });
    }
    let body = null;
    try { body = await request.json(); }
    catch (e) { return new Response(JSON.stringify({ error: "Bad JSON." }), { status: 400, headers: h }); }
    const credential = body && typeof body.credential === "string" ? body.credential : "";
    const suppliedId = body && typeof body.client_id === "string" ? body.client_id.trim() : "";
    const envId = (env && env.GOOGLE_CLIENT_ID) || "";
    if (envId && suppliedId && suppliedId !== envId) {
      return new Response(JSON.stringify({ error: "Client mismatch." }), { status: 403, headers: h });
    }
    const aud = envId || suppliedId;
    if (!aud) {
      return new Response(JSON.stringify({ error: "No client ID available." }), { status: 400, headers: h });
    }
    if (!credential) {
      return new Response(JSON.stringify({ error: "No credential." }), { status: 400, headers: h });
    }
    let v;
    try { v = await verifyGoogleCredential(credential, aud); }
    catch (e) { return new Response(JSON.stringify({ error: "Verification failed." }), { status: 502, headers: h }); }
    if (!v.ok) {
      return new Response(JSON.stringify({ error: "Invalid credential: " + v.error }), { status: 401, headers: h });
    }
    const pl = v.payload;
    const profile = {
      title: String(pl.name || pl.email || "Google Account").slice(0, 100),
      handle: String(pl.email || "").slice(0, 100),
      avatar: String(pl.picture || ""),
    };
    const sealed = await sealSession({ id_token: true, sub: pl.sub, email: pl.email || "", profile }, env);
    if (sealed) {
      h.append("Set-Cookie", `prometheus_identity=${sealed}; HttpOnly; Secure; SameSite=None; Path=/; Max-Age=2592000`);
      return new Response(JSON.stringify({ ok: true, profile, api: false, session: true }), { status: 200, headers: h });
    }
    return new Response(JSON.stringify({ ok: true, profile, api: false, session: false }), { status: 200, headers: h });
  }

  if (p === "/auth/session") {
    const h = corsCredHeaders(request);
    h.set("content-type", "application/json; charset=utf-8");
    h.set("Cache-Control", "no-store");
    const configured = oauthConfigured(env);
    if (!configured) {
      return new Response(JSON.stringify({ configured: false, authenticated: false, profile: null }), { status: 200, headers: h });
    }
    const { session, refreshedCookie } = await getActiveOAuthSession(request, env);
    if (refreshedCookie) h.append("Set-Cookie", refreshedCookie);
    const identitySess = await getIdentitySession(request, env);
    return new Response(JSON.stringify({
      configured: true,
      authenticated: !!session,
      profile: session ? (session.profile || null) : null,
      identity: identitySess && identitySess.profile ? identitySess.profile : null,
    }), { status: 200, headers: h });
  }

  if (p === "/auth/yt") {
    const h = corsCredHeaders(request);
    h.set("content-type", "application/json; charset=utf-8");
    h.set("Cache-Control", "no-store");
    const { session, refreshedCookie } = await getActiveOAuthSession(request, env);
    if (refreshedCookie) h.append("Set-Cookie", refreshedCookie);
    if (!session) {
      return new Response(JSON.stringify({ error: "Not signed in." }), { status: 401, headers: h });
    }
    const tab = url.searchParams.get("tab") || "subs";
    let endpoint = "subscriptions?part=snippet&mine=true&maxResults=25&order=alphabetical";
    if (tab === "playlists") endpoint = "playlists?part=snippet&mine=true&maxResults=20";
    else if (tab === "liked") endpoint = "videos?part=snippet&myRating=like&maxResults=20";
    try {
      const yr = await fetch("https://www.googleapis.com/youtube/v3/" + endpoint, {
        headers: { "Authorization": "Bearer " + session.access_token },
      });
      const yj = await yr.json();
      if (!yr.ok) {
        return new Response(JSON.stringify({ error: (yj && yj.error && yj.error.message) || ("YouTube API error " + yr.status) }), { status: yr.status, headers: h });
      }
      const items = (yj.items || []).map((it) => {
        const sn = it.snippet || {};
        const thumb = (sn.thumbnails && sn.thumbnails.default && sn.thumbnails.default.url) || "";
        if (tab === "playlists") {
          return { title: sn.title || "Playlist", sub: "Playlist", url: "https://www.youtube.com/playlist?list=" + encodeURIComponent(it.id), thumb };
        }
        if (tab === "liked") {
          return { title: sn.title || "Video", sub: sn.channelTitle || "Liked video", url: "https://www.youtube.com/watch?v=" + encodeURIComponent(it.id), thumb };
        }
        const chId = sn.resourceId && sn.resourceId.channelId;
        return { title: sn.title || "Channel", sub: "Subscribed channel", url: chId ? ("https://www.youtube.com/channel/" + encodeURIComponent(chId)) : "https://www.youtube.com/", thumb };
      });
      return new Response(JSON.stringify({ items }), { status: 200, headers: h });
    } catch (e) {
      return new Response(JSON.stringify({ error: "Failed to query YouTube API." }), { status: 502, headers: h });
    }
  }

  if (p === "/auth/logout") {
    const h = corsCredHeaders(request);
    h.set("content-type", "application/json; charset=utf-8");
    const { session } = await getActiveOAuthSession(request, env);
    if (session && session.access_token) {
      fetch("https://oauth2.googleapis.com/revoke?token=" + encodeURIComponent(session.access_token), { method: "POST" }).catch(() => {});
    }
    h.append("Set-Cookie", "prometheus_session=; HttpOnly; Secure; SameSite=None; Path=/; Max-Age=0");
    h.append("Set-Cookie", "prometheus_identity=; HttpOnly; Secure; SameSite=None; Path=/; Max-Age=0");
    return new Response(JSON.stringify({ ok: true }), { status: 200, headers: h });
  }

  return null;
}

// A DDG bot-check ("anomaly" captcha) can never complete through the proxy:
// its images/cookies/tokens belong to the Worker's egress session, so serve
// our own interstitial instead of a broken captcha.
// Marginalia (old text UI) answers plain GETs with no captcha — only a ~2s
// politeness wait redeemed via an sst token. Server-side flow: wait page ->
// sleep -> redeem -> parse result cards -> render our own results page so
// everything stays inside the proxy.
// Brave Search API: official JSON, own index, no scraping or bot-walls.
// Needs a free API key stored as a Worker secret named BRAVE_KEY.
function ytThumbFromUrl(u) {
  try {
    const t = new URL(u);
    const h = t.hostname.toLowerCase();
    let id = null;
    if (h === "youtu.be") id = (t.pathname.split("/")[1] || "").trim();
    else if (h === "youtube.com" || h === "www.youtube.com" || h === "m.youtube.com") {
      if ((t.pathname === "/watch" || t.pathname === "/watch/") && t.searchParams.has("v")) {
        id = t.searchParams.get("v") || "";
      } else {
        for (const p of ["/shorts/", "/live/", "/embed/"]) {
          if (t.pathname.startsWith(p)) {
            id = t.pathname.slice(p.length).split("/")[0];
            break;
          }
        }
      }
    }
    return (id && /^[A-Za-z0-9_-]{11}$/.test(id)) ? ("https://i.ytimg.com/vi/" + id + "/mqdefault.jpg") : "";
  } catch (e) { return ""; }
}
async function braveSearch(qq, url, env, page) {
  const ctrl = new AbortController();
  const to = setTimeout(() => ctrl.abort(), 12000);
  try {
    const r = await fetch("https://api.search.brave.com/res/v1/web/search?q=" + encodeURIComponent(qq) + "&count=9&offset=" + ((page - 1) * 9) + "&safesearch=moderate&text_decorations=false&extra_snippets=true&result_filter=web", {
      headers: { "Accept": "application/json", "X-Subscription-Token": env.BRAVE_KEY },
      signal: ctrl.signal,
    });
    if (!r.ok) return null;
    const j = await r.json();
    const raw = (j && j.web && Array.isArray(j.web.results)) ? j.web.results : [];
    const items = raw.filter((x) => x && typeof x.url === "string").map((x) => {
      const extra = Array.isArray(x.extra_snippets) && x.extra_snippets.length ? String(x.extra_snippets[0]) : "";
      const desc = String(x.description || extra || "").replace(/<[^>]+>/g, "").replace(/\s+/g, " ").trim().slice(0, 300);
      const thumb = (x.thumbnail && typeof x.thumbnail.src === "string" && /^https?:\/\//.test(x.thumbnail.src))
        ? x.thumbnail.src
        : ytThumbFromUrl(x.url);
      const icon = (x.profile && typeof x.profile.img === "string" && /^https?:\/\//.test(x.profile.img)) ? x.profile.img : "";
      const age = typeof x.age === "string" ? x.age.slice(0, 40) : "";
      return {
        url: x.url,
        title: String(x.title || x.url).slice(0, 150),
        desc,
        thumb,
        icon,
        age,
      };
    });
    if (!items.length) return null;
    return { items, hasMore: raw.length >= 9 };
  } catch (e) {
    return null;
  } finally {
    clearTimeout(to);
  }
}
const MARGINALIA_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";
async function marginaliaSearch(qq, url, page) {
  const M = "https://old-search.marginalia.nu";
  const qe = encodeURIComponent(qq);
  const h = { "User-Agent": MARGINALIA_UA, "Accept": "text/html", "Accept-Language": "en-US,en;q=0.9" };
  const r1 = await fetch(M + "/search?query=" + qe + (page > 1 ? "&offset=" + ((page - 1) * 10) : ""), { headers: h });
  if (!r1.ok) return null;
  const w = await r1.text();
  if (!w.includes("sst=") && w.includes("search-result")) return wrapMarginalia(w);
  const m = w.match(/sst=(S-[\w-]+)/);
  if (!m) return null;
  await new Promise((res) => setTimeout(res, 2200));
  const r2 = await fetch(M + "/search?query=" + qe + "&sst=" + m[1], {
    headers: { ...h, "Referer": M + "/search?query=" + qe },
  });
  if (!r2.ok) return null;
  const html = await r2.text();
  if (!html.includes("search-result")) return null;
  return wrapMarginalia(html);
}
function wrapMarginalia(html) {
  const all = extractMarginaliaItems(html);
  if (!all.length) return null;
  return { items: all, hasMore: all.length > 12 };
}
function extractMarginaliaItems(html) {
  const strip = (x) => x.replace(/<[^>]+>/g, "").replace(/\s+/g, " ").trim();
  const items = [];
  const blocks = [...html.matchAll(/<section[^>]*class="card search-result"[^>]*>([\s\S]*?)<\/section>/g)];
  for (const b of blocks) {
    const u = b[1].match(/<a[^>]+class="title"[^>]+href="([^"]+)"/);
    if (!u || !/^https?:\/\//.test(u[1])) continue;
    const t = b[1].match(/<a[^>]+class="title"[^>]*>([\s\S]*?)<\/a>/);
    const d = b[1].match(/<p[^>]*class="(?:description|snippet)"[^>]*>([\s\S]*?)<\/p>/) || b[1].match(/<p[^>]*>([\s\S]*?)<\/p>/);
    items.push({
      url: u[1],
      title: t ? strip(t[1]).slice(0, 150) || u[1] : u[1],
      desc: d ? strip(d[1]).slice(0, 300) : "",
      thumb: ytThumbFromUrl(u[1]),
      icon: "",
      age: "",
    });
  }
  return items;
}
function fallbackBlurb(u) {
  try {
    const p = new URL(u);
    const host = p.hostname.replace(/^www\./, "");
    const seg = p.pathname.replace(/^\/+|\/+$/g, "").replace(/[-_]+/g, " ");
    return seg ? `Page on ${host} (${seg.slice(0, 70)})` : `Visit ${host} through Prometheus.`;
  } catch (e) { return ""; }
}
function renderWebResults(items, qq, url, source, page, hasMore, maxPage, force, startNum) {
  items = (items || []).filter((it) => it && /^https?:\/\//.test(it.url)).slice(0, 12);
  if (!items.length && !force) return null;
  page = Math.min(99, Math.max(1, page | 0 || 1));
  const baseNum = (typeof startNum === "number" && startNum >= 1) ? (startNum | 0) : (((page - 1) * 9) + 1);
  const selfBase = url.origin + url.pathname;
  const cards = items.length ? items.map((it, i) => {
    const href = px(selfBase, it.url);
    const blurb = (it.desc || "").trim() || fallbackBlurb(it.url);
    const thumbSrc = it.thumb ? (px(selfBase, it.thumb)) : "";
    const iconHtml = it.icon
      ? `<img class="fav" loading="lazy" src="${escHtml(px(selfBase, it.icon))}" onerror="this.style.display='none'">`
      : "";
    const thumbHtml = thumbSrc
      ? `<a class="th" href="${escHtml(href)}"><img loading="lazy" src="${escHtml(thumbSrc)}" alt="" onerror="this.parentNode.style.display='none'"></a>`
      : "";
    const urlText = it.url.length > 80 ? it.url.slice(0, 80) + "\u2026" : it.url;
    const ageHtml = it.age ? `<span class="age"> &bull; ${escHtml(it.age)}</span>` : "";
    return `<div class="r"><div class="n">${baseNum + i}</div><div class="body">`
      + `<div class="head">${iconHtml}<a class="t" href="${escHtml(href)}">${escHtml(it.title)}</a></div>`
      + `<div class="u">${escHtml(urlText)}${ageHtml}</div>`
      + (blurb ? `<div class="d">${escHtml(blurb)}</div>` : "")
      + `</div>${thumbHtml}</div>`;
  }).join("") : '<p class="none">No more results on this page. Head back with Prev.</p>';
  const pageHtml = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">`
    + `<meta name="viewport" content="width=device-width,initial-scale=1">`
    + `<title>Prometheus Search Results</title>`
    + `<style>body{background:#0a0f0a;color:#c9e6c9;font-family:system-ui,sans-serif;margin:0;padding:24px}`
    + chromeCss() + heroCss()
    + `.wrap{max-width:760px;margin:0 auto}`
    + `.r{display:flex;gap:14px;align-items:flex-start;margin-bottom:14px;padding:13px 15px;background:#0d150d;border:1px solid #16301b;border-radius:10px}`
    + `.n{color:#2f7a3f;font-weight:700;font-size:13px;padding-top:2px;flex:none;min-width:22px;text-align:right}`
    + `.body{flex:1;min-width:0}`
    + `.head{display:flex;align-items:center;gap:8px}`
    + `.fav{width:16px;height:16px;border-radius:3px;flex:none;object-fit:contain;background:#0a0f0a}`
    + `a.t{color:#7dd3a8;font-size:16px;font-weight:600;text-decoration:none;line-height:1.35}a.t:hover{text-decoration:underline}`
    + `.u{color:#4ade80;font-size:12px;margin:3px 0 6px;word-break:break-all}.age{color:#6a9a6a}`
    + `.d{font-size:13px;line-height:1.5;color:#a9cfa9;display:-webkit-box;-webkit-line-clamp:3;-webkit-box-orient:vertical;overflow:hidden}`
    + `a.th{flex:none;width:116px;height:72px;border-radius:8px;overflow:hidden;border:1px solid #1f5c2e;background:#0a0f0a;display:block}`
    + `a.th img{width:100%;height:100%;object-fit:cover;display:block}`
    + `@media(max-width:520px){a.th{width:88px;height:58px}}`
    + `.src{margin-top:24px;font-size:12px;color:#2f7a3f}`
    + `.pager{display:flex;gap:8px;justify-content:center;margin:28px 0 8px;flex-wrap:wrap}`
    + `.pg{padding:8px 14px;border:1px solid #1f5c2e;border-radius:8px;color:#4ade80;text-decoration:none;font-size:14px}`
    + `.pg.cur{background:#16a34a;color:#fff;border-color:#16a34a}.none{color:#6a9a6a;font-size:14px}.gap{color:#2f7a3f;padding:8px 2px}</style></head>`
    + `<body><div class="wrap"><div id="rhero">${heroHtml(selfBase, qq, true)}</div><script>try{if(window.self!==window.top){document.getElementById('rhero').style.display='none'}}catch(e){}</script>`
    + cards
    + pagerHtml(selfBase, qq, page, !!hasMore, maxPage)
    + `<div class="src">Results via ${escHtml(source)}, rendered inside the proxy. Result links open inside the proxy.</div><script>try{parent.postMessage({prometheus:"nav",home:false,title:"Prometheus Search Results",url:${safeJsonForScript(qq)}},"*")}catch(e){}</script>`
    + `</div></body></html>`;
  const res = new Response(pageHtml, { status: 200, headers: { "content-type": "text/html; charset=utf-8", "Access-Control-Allow-Origin": "*" } });
  try {
    const cache = caches.default;
    cache.put(new Request(selfBase + "?q=" + encodeURIComponent(qq) + "&p=" + page + "&v=3"), res.clone()).catch(() => {});
  } catch (e) {}
  return res;
}
function isYouTubeHost(h) {
  h = (h || "").toLowerCase();
  return h === "youtube.com" || h === "www.youtube.com" || h === "m.youtube.com" || h === "youtu.be" || h.endsWith(".youtube.com");
}
function safeJsonForScript(val) {
  return JSON.stringify(val).replace(/</g, "\\u003c").replace(/\u2028/g, "\\u2028").replace(/\u2029/g, "\\u2029");
}
// Inject <base> + client shim into proxied YouTube HTML so the actual YouTube
// page renders inside the Prometheus shell, API calls (/youtubei/v1/*) stay
// routed through the Worker, links/search stay in-proxy, and watch pages
// automatically fall back to the youtube-nocookie embed player if native
// playback fails (e.g. datacenter IP / BotGuard / LOGIN_REQUIRED).
function rewriteYouTubeHtml(bodyText, target, url) {
  const selfBase = url.origin + url.pathname;
  const origin = target.origin;
  const shim = String.raw`<script>(function(){
  var SELF_BASE = ${safeJsonForScript(selfBase)};
  try { SELF_BASE = SELF_BASE.split("/").slice(0, 3).join("/"); } catch (e) {}
  var CURRENT_URL = ${safeJsonForScript(target.toString())};
  var TARGET_ORIGIN = ${safeJsonForScript(target.origin)};

  function notifyParent() {
    try {
      parent.postMessage({ prometheus: "nav", home: false, url: CURRENT_URL, title: document.title || "" }, "*");
    } catch (e) {}
  }
  notifyParent();

  function toProxy(u) {
    try {
      var abs = new URL(u, CURRENT_URL).toString();
      var parsed = new URL(abs);
      if (parsed.origin === location.origin) return abs;
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return u;
      var rest = parsed.host + parsed.pathname + parsed.search + (parsed.hash || "");
      if (rest.charAt(0) === "/") rest = rest.slice(1);
      return SELF_BASE + (parsed.protocol === "http:" ? "/http/" : "/") + rest;
    } catch (e) { return u; }
  }

  function shouldProxyRequest(u) {
    try {
      var parsed = new URL(u, CURRENT_URL);
      if (parsed.origin === location.origin) return false;
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
      var h = parsed.hostname.toLowerCase();
      if (h === "www.youtube-nocookie.com" || h === "youtube-nocookie.com") return false;
      if (h === "youtube.com" || h.endsWith(".youtube.com") || h === "youtu.be"
        || h.endsWith(".googlevideo.com") || h === "www.gstatic.com" || h === "gstatic.com") return true;
      if (h === "accounts.google.com" || h.endsWith(".accounts.google.com")) return true;
      try {
        var ch = new URL(CURRENT_URL).hostname.toLowerCase();
        if ((ch === "accounts.google.com" || ch.endsWith(".accounts.google.com")
          || ch === "mail.google.com" || ch.endsWith(".mail.google.com"))
          && (h === "ssl.gstatic.com" || h.endsWith(".ssl.gstatic.com")
            || h === "www.gstatic.com" || h === "gstatic.com"
            || h === "apis.google.com" || h.endsWith(".apis.google.com")
            || h === "play.google.com" || h.endsWith(".play.google.com"))) return true;
      } catch (eG) {}
      try {
        var cur = new URL(CURRENT_URL);
        if (cur.hostname.toLowerCase() === h) return true;
        var baseHost = cur.hostname.toLowerCase().replace(/^www\./, "");
        var targHost = h.replace(/^www\./, "");
        if (baseHost === targHost || targHost.endsWith("." + baseHost) || baseHost.endsWith("." + targHost)) return true;
        if ((h === "accounts.google.com" || h.endsWith(".accounts.google.com"))
          && (cur.hostname.toLowerCase() === "mail.google.com" || cur.hostname.toLowerCase().endsWith(".mail.google.com"))) return true;
      } catch (e2) {}
      return false;
    } catch (e) { return false; }
  }

  function isTelemetryUrl(u) {
    try {
      var parsed = new URL(u, CURRENT_URL);
      var h = parsed.hostname.toLowerCase();
      if (h === "googleads.g.doubleclick.net" || h.endsWith(".doubleclick.net")) return true;
      var p = parsed.pathname;
      return p.indexOf("/api/stats/") === 0 || p.indexOf("/youtubei/v1/log_event") === 0 || p === "/ptracking" || p === "/generate_204";
    } catch (e) { return false; }
  }

  // Neutralize service worker registration on the Worker origin.
  try {
    if (navigator.serviceWorker && navigator.serviceWorker.register) {
      navigator.serviceWorker.register = function() {
        return Promise.reject(new Error("ServiceWorker disabled in proxy"));
      };
    }
  } catch (e) {}

  // Drop telemetry beacons so they don't waste Worker quota or spam errors.
  try {
    if (navigator.sendBeacon) {
      var origBeacon = navigator.sendBeacon.bind(navigator);
      navigator.sendBeacon = function(u, data) {
        if (isTelemetryUrl(u)) return true;
        return origBeacon(shouldProxyRequest(u) ? toProxy(u) : u, data);
      };
    }
  } catch (e) {}

  function isMediaChunkUrl(u) {
    try {
      var parsed = new URL(u, CURRENT_URL);
      return parsed.hostname.toLowerCase().endsWith(".googlevideo.com") && parsed.pathname.indexOf("/videoplayback") === 0;
    } catch (e) { return false; }
  }

  var mediaFailCount = 0;
  function noteMediaFailure() {
    mediaFailCount++;
    if (mediaFailCount >= 2) {
      var vid = getVideoId(CURRENT_URL);
      if (vid) mountEmbed(vid, lastPlayTime);
    }
  }

  // Hook fetch() so YouTube's /youtubei/v1/* POSTs and media calls stay in-proxy.
  try {
    var origFetch = window.fetch;
    window.fetch = function(input, init) {
      try {
        if (typeof input === "string" || input instanceof URL) {
          var s = String(input);
          if (isTelemetryUrl(s)) return Promise.resolve(new Response("", { status: 204 }));
          if (shouldProxyRequest(s)) {
            var nextInit = init ? Object.assign({}, init) : {};
            if (nextInit.mode === "cors" || nextInit.mode === "no-cors") nextInit.mode = "same-origin";
            var isChunk = isMediaChunkUrl(s);
            var p1 = origFetch.call(window, toProxy(s), nextInit);
            if (isChunk) {
              return p1.then(function(res) {
                if (res && (res.status === 403 || res.status === 530 || res.status >= 500)) noteMediaFailure();
                return res;
              }, function(err) {
                noteMediaFailure();
                throw err;
              });
            }
            return p1;
          }
        } else if (input instanceof Request) {
          var ru = input.url;
          if (isTelemetryUrl(ru)) return Promise.resolve(new Response("", { status: 204 }));
          if (shouldProxyRequest(ru)) {
            var reqInit = Object.assign({
              method: input.method,
              headers: input.headers,
              redirect: input.redirect,
              signal: input.signal
            }, init || {});
            if (reqInit.mode === "cors" || reqInit.mode === "no-cors") reqInit.mode = "same-origin";
            var isChunk2 = isMediaChunkUrl(ru);
            var runReq = function() {
              var p2 = origFetch.call(window, toProxy(ru), reqInit);
              if (isChunk2) {
                return p2.then(function(res) {
                  if (res && (res.status === 403 || res.status === 530 || res.status >= 500)) noteMediaFailure();
                  return res;
                }, function(err) {
                  noteMediaFailure();
                  throw err;
                });
              }
              return p2;
            };
            if (reqInit.method !== "GET" && reqInit.method !== "HEAD" && !(init && "body" in init)) {
              return input.clone().arrayBuffer().then(function(buf) {
                if (buf && buf.byteLength) reqInit.body = buf;
                return runReq();
              });
            }
            return runReq();
          }
        }
      } catch (e) {}
      return origFetch.apply(window, arguments);
    };
  } catch (e) {}

  // Hook XMLHttpRequest so legacy XHR API/player requests stay in-proxy.
  try {
    var origXhrOpen = XMLHttpRequest.prototype.open;
    var origXhrSend = XMLHttpRequest.prototype.send;
    var origXhrSetHeader = XMLHttpRequest.prototype.setRequestHeader;
    XMLHttpRequest.prototype.open = function(method, u) {
      this.__prometheusDrop = false;
      this.__prometheusChunk = false;
      try {
        if (typeof u === "string") {
          if (isTelemetryUrl(u)) {
            this.__prometheusDrop = true;
            return;
          }
          if (shouldProxyRequest(u)) {
            this.__prometheusChunk = isMediaChunkUrl(u);
            var args = Array.prototype.slice.call(arguments);
            args[1] = toProxy(u);
            return origXhrOpen.apply(this, args);
          }
        }
      } catch (e) {}
      return origXhrOpen.apply(this, arguments);
    };
    XMLHttpRequest.prototype.setRequestHeader = function() {
      if (this.__prometheusDrop) return;
      return origXhrSetHeader.apply(this, arguments);
    };
    XMLHttpRequest.prototype.send = function() {
      if (this.__prometheusDrop) return;
      if (this.__prometheusChunk) {
        this.addEventListener("load", function() {
          if (this.status === 403 || this.status === 530 || this.status >= 500) noteMediaFailure();
        });
        this.addEventListener("error", function() { noteMediaFailure(); });
      }
      return origXhrSend.apply(this, arguments);
    };
  } catch (e) {}

  // Keep History.prototype.pushState / replaceState anchored to proxied paths on
  // the Worker origin (including empty-string URLs, which would otherwise
  // resolve against <base href="https://www.youtube.com/"> and throw SecurityError).
  function wrapHistory(fnName) {
    try {
      var orig = History.prototype[fnName];
      History.prototype[fnName] = function(state, title, u) {
        var nextArg = u;
        if (arguments.length >= 3) {
          if (u == null || u === "") {
            nextArg = location.href;
          } else {
            try {
              var abs = new URL(String(u), CURRENT_URL).toString();
              if (/^https?:\/\//i.test(abs)) {
                CURRENT_URL = abs;
                nextArg = toProxy(abs);
                notifyParent();
                schedulePlayerCheck();
              } else {
                nextArg = location.href;
              }
            } catch (e) {
              nextArg = location.href;
            }
          }
        }
        try {
          return arguments.length >= 3
            ? orig.call(this, state, title, nextArg)
            : orig.call(this, state, title);
        } catch (e) {
          try { return orig.call(this, state, title, location.href); } catch (e2) {}
        }
      };
    } catch (e) {}
  }
  wrapHistory("pushState");
  wrapHistory("replaceState");

  // Intercept link clicks (including Shadow DOM via composedPath) so navigation
  // always loads through the Worker instead of hitting X-Frame-Options.
  document.addEventListener("click", function(e) {
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    var path = e.composedPath ? e.composedPath() : [];
    var a = null;
    for (var i = 0; i < path.length; i++) {
      if (path[i] && path[i].tagName === "A" && path[i].getAttribute && path[i].getAttribute("href")) {
        a = path[i];
        break;
      }
    }
    if (!a && e.target && e.target.closest) a = e.target.closest("a[href]");
    if (!a) return;
    var raw = a.getAttribute("href");
    if (!raw || raw.charAt(0) === "#" || /^javascript:/i.test(raw)) return;
    try {
      var abs = new URL(raw, CURRENT_URL).toString();
      if (!/^https?:\/\//i.test(abs)) return;
      e.preventDefault();
      e.stopPropagation();
      location.href = toProxy(abs);
    } catch (err) {}
  }, true);

  // Intercept GET forms (e.g. YouTube's search bar) to stay inside the proxy.
  document.addEventListener("submit", function(e) {
    var form = e.target;
    if (!form || form.tagName !== "FORM") return;
    var method = (form.getAttribute("method") || "get").toLowerCase();
    if (method !== "get") return;
    try {
      var action = new URL(form.getAttribute("action") || CURRENT_URL, CURRENT_URL);
      var fd = new FormData(form);
      fd.forEach(function(val, key) { action.searchParams.set(key, String(val)); });
      e.preventDefault();
      e.stopPropagation();
      location.href = toProxy(action.toString());
    } catch (err) {}
  }, true);

  // Watch-page native playback monitor + seamless youtube-nocookie embed fallback.
  function getVideoId(u) {
    try {
      var parsed = new URL(u, TARGET_ORIGIN);
      var h = parsed.hostname.toLowerCase();
      if (h === "youtu.be") {
        var id0 = parsed.pathname.split("/")[1] || "";
        return /^[A-Za-z0-9_-]{11}$/.test(id0) ? id0 : null;
      }
      if (h === "youtube.com" || h.endsWith(".youtube.com")) {
        if ((parsed.pathname === "/watch" || parsed.pathname === "/watch/") && parsed.searchParams.has("v")) {
          var id1 = parsed.searchParams.get("v") || "";
          return /^[A-Za-z0-9_-]{11}$/.test(id1) ? id1 : null;
        }
        var prefixes = ["/shorts/", "/live/", "/embed/", "/v/"];
        for (var i = 0; i < prefixes.length; i++) {
          if (parsed.pathname.indexOf(prefixes[i]) === 0) {
            var id2 = parsed.pathname.slice(prefixes[i].length).split("/")[0].split("?")[0];
            return /^[A-Za-z0-9_-]{11}$/.test(id2) ? id2 : null;
          }
        }
      }
    } catch (e) {}
    return null;
  }

  var mountedVid = null;
  var checkTimer = null;
  var deadlineTimer = null;
  var lastPlayTime = 0;

  function findPlayerHost() {
    var sels = [
      "#player-container-outer",
      "#player-container-inner",
      "#movie_player",
      "ytd-player #container",
      "#player-container",
      "#player-container-id",
      "#shorts-player",
      "#player"
    ];
    for (var i = 0; i < sels.length; i++) {
      var el = document.querySelector(sels[i]);
      if (el && el.offsetWidth > 0) return el;
    }
    for (var j = 0; j < sels.length; j++) {
      var el2 = document.querySelector(sels[j]);
      if (el2) return el2;
    }
    return null;
  }

  function recordPlayTime() {
    try {
      var vids = document.querySelectorAll("video");
      for (var i = 0; i < vids.length; i++) {
        var v = vids[i];
        if (v && typeof v.currentTime === "number" && isFinite(v.currentTime) && v.currentTime > lastPlayTime) {
          lastPlayTime = v.currentTime;
        }
      }
    } catch (e) {}
  }

  function hasNativeError() {
    var errSels = [
      ".ytp-error",
      ".ytp-error-content-wrap",
      ".ytp-error-content",
      "yt-player-error-message-renderer",
      "#error-screen"
    ];
    for (var i = 0; i < errSels.length; i++) {
      var el = document.querySelector(errSels[i]);
      if (el && !el.hidden && el.offsetHeight > 0 && (el.textContent || "").trim().length > 0) return true;
    }
    try {
      var vids = document.querySelectorAll("video");
      for (var j = 0; j < vids.length; j++) {
        if (vids[j] && vids[j].error) return true;
      }
    } catch (e) {}
    try {
      var pr = window.ytInitialPlayerResponse;
      if (pr && pr.playabilityStatus && pr.playabilityStatus.status && pr.playabilityStatus.status !== "OK") {
        return true;
      }
    } catch (e) {}
    return false;
  }

  function hasWorkingVideo() {
    var vids = document.querySelectorAll("video");
    for (var i = 0; i < vids.length; i++) {
      var v = vids[i];
      if (v.error) return false;
      if (v.readyState >= 2 && (v.duration > 0 || !v.paused)) return true;
    }
    return false;
  }

  function mountEmbed(vid, startSeconds) {
    if (!vid || mountedVid === vid) return;
    var host = findPlayerHost();
    if (!host) return;
    recordPlayTime();
    var startSec = Math.floor(typeof startSeconds === "number" && startSeconds > 0 ? startSeconds : lastPlayTime);
    mountedVid = vid;
    clearInterval(checkTimer);
    clearTimeout(deadlineTimer);
    try {
      var vids = document.querySelectorAll("video");
      for (var i = 0; i < vids.length; i++) {
        try { vids[i].pause(); vids[i].muted = true; } catch (e) {}
      }
      var nativeErrs = document.querySelectorAll("#error-screen, yt-player-error-message-renderer, .ytp-error, .ytp-error-content-wrap");
      for (var n = 0; n < nativeErrs.length; n++) {
        try { nativeErrs[n].style.setProperty("display", "none", "important"); } catch (e) {}
      }
    } catch (e) {}
    var existing = document.querySelectorAll("iframe[data-prometheus-embed]");
    for (var k = 0; k < existing.length; k++) existing[k].remove();
    try {
      if (getComputedStyle(host).position === "static") host.style.position = "relative";
      if (host.getBoundingClientRect().height < 140) {
        host.style.aspectRatio = "16 / 9";
        host.style.minHeight = "360px";
      }
    } catch (e) {}
    var iframe = document.createElement("iframe");
    iframe.setAttribute("data-prometheus-embed", vid);
    iframe.src = "https://www.youtube-nocookie.com/embed/" + encodeURIComponent(vid)
      + "?rel=0&autoplay=1" + (startSec > 2 ? ("&start=" + startSec) : "");
    iframe.allow = "accelerometer; autoplay; clipboard-write; encrypted-media; gyroscope; picture-in-picture; web-share";
    iframe.allowFullscreen = true;
    iframe.referrerPolicy = "strict-origin-when-cross-origin";
    iframe.style.cssText = "position:absolute;inset:0;width:100%;height:100%;border:0;z-index:2147483640;background:#000;";
    host.appendChild(iframe);
  }

  function schedulePlayerCheck() {
    clearInterval(checkTimer);
    clearTimeout(deadlineTimer);
    var vid = getVideoId(CURRENT_URL);
    if (!vid) {
      mountedVid = null;
      lastPlayTime = 0;
      mediaFailCount = 0;
      return;
    }
    if (mountedVid && mountedVid !== vid) {
      mountedVid = null;
      lastPlayTime = 0;
      mediaFailCount = 0;
      var stale = document.querySelectorAll("iframe[data-prometheus-embed]");
      for (var i = 0; i < stale.length; i++) stale[i].remove();
    }
    // Keep monitoring for the full lifetime of the watch page so mid-video
    // native playback failures (e.g. rotating-IP googlevideo 403 / .ytp-error)
    // automatically swap to the embed player at the current timestamp.
    checkTimer = setInterval(function() {
      if (mountedVid === vid) { clearInterval(checkTimer); return; }
      recordPlayTime();
      if (hasNativeError()) {
        mountEmbed(vid, lastPlayTime);
      }
    }, 650);
    deadlineTimer = setTimeout(function() {
      if (mountedVid === vid) return;
      if (!hasWorkingVideo()) mountEmbed(vid, lastPlayTime);
    }, 5500);
  }

  document.addEventListener("DOMContentLoaded", function() {
    notifyParent();
    schedulePlayerCheck();
  });
  window.addEventListener("load", function() {
    notifyParent();
    schedulePlayerCheck();
  });
})();</script>`;

  // Rewrite root-relative static asset URLs (/s/*, /yts/*) directly to
  // YouTube's origin instead of injecting <base>, because <base> causes
  // History.replaceState("/") to throw a cross-origin SecurityError and breaks
  // inline <svg><use href="#..."> icons.
  bodyText = bodyText
    .replace(/(src|href)="(\/(?:s|yts)\/[^"]*)"/g, (_, attr, path) => `${attr}="${px(selfBase, origin + path)}"`)
    .replace(/(src|href)='(\/(?:s|yts)\/[^']*)'/g, (_, attr, path) => `${attr}='${px(selfBase, origin + path)}'`);

  if (/<head[^>]*>/i.test(bodyText)) {
    return bodyText.replace(/<head[^>]*>/i, (m) => m + shim);
  }
  return shim + bodyText;
}
// Shared page chrome: every worker-rendered page gets the same header with
// a home button and the same search box, so navigation never strands you.
function chromeCss() {
  return `.phead{display:flex;gap:10px;align-items:center;margin-bottom:20px;flex-wrap:wrap}`
    + `.phead a.brand{color:#4ade80;font-weight:800;letter-spacing:2px;font-size:17px;text-decoration:none;white-space:nowrap;flex:none}`
    + `.phead form{display:flex;gap:8px;flex:1;min-width:200px;margin:0}`
    + `.phead input{flex:1;padding:10px 14px;border-radius:10px;border:1px solid #1f5c2e;background:#0e160e;color:#e6f5e6;font-size:15px;background:#0e160e}`
    + `.phead button{padding:10px 20px;border-radius:10px;border:0;background:#16a34a;color:#fff;font-weight:700;cursor:pointer;font-size:14px}`;
}
// Omnibox: one box takes both. No spaces + (scheme or dotted host) = URL.
function looksLikeUrl(q) {
  const t = (q || "").trim();
  if (!t || /\s/.test(t)) return false;
  if (/^(https?:\/\/)/i.test(t)) return true;
  return /^([\w-]+(\.[\w-]+)+)(:\d+)?(\/\S*)?$/.test(t);
}
function asUrl(q) {
  const t = q.trim();
  return /^(https?:\/\/)/i.test(t) ? t : "https://" + t;
}
// Shared hero: identical on home and results pages. One box, server decides.
function heroCss() {
  return `.hero{margin:0 auto;text-align:center;padding:32px 0;max-width:640px}`
    + `.hero h1{color:#4ade80;font-size:40px;margin:0 0 6px;letter-spacing:2px}`
    + `.hero.compact h1{font-size:26px}`
    + `.hero.compact{padding:8px 0 20px}`
    + `.hero h1,.hero form{transition:transform .65s cubic-bezier(.22,.61,.21,1),opacity .65s cubic-bezier(.22,.61,.21,1),margin .65s cubic-bezier(.22,.61,.21,1);will-change:transform,opacity}`
    + `.hero.leaving h1{transform:translateY(-26px) scale(.86);opacity:0;margin:0}`
    + `.hero.leaving form{transform:translateY(-18px);opacity:.25}`
    + `@media (prefers-reduced-motion:reduce){.hero h1,.hero form{transition:none}}`
    + `.hero form{display:flex;gap:8px}`
    + `.hero input{flex:1;padding:14px 18px;border-radius:12px;border:1px solid #1f5c2e;background:#0e160e;color:#e6f5e6;font-size:16px}`
    + `.hero button{padding:14px 26px;border-radius:12px;border:0;background:#16a34a;color:#fff;font-weight:700;cursor:pointer;font-size:16px}`;
}
function heroHtml(selfBase, qq, compact) {
  return `<div class="hero${compact ? " compact" : ""}"><h1>PROMETHEUS</h1>`
    + `<form action="${escHtml(selfBase)}" method="get"><input name="q" value="${escHtml(qq || "")}" autocomplete="off"><button type="submit">Go</button></form></div>`;
}
function homeBar(selfBase, queryValue) {
  let home = selfBase;
  try { home = new URL(selfBase).origin + "/"; } catch (e) {}
  return `<div class="phead"><a class="brand" href="${escHtml(home)}" title="Prometheus home">PROMETHEUS</a>`
    + `<form action="${escHtml(selfBase)}" method="get"><input name="q" value="${escHtml(queryValue || "")}" autocomplete="off"><button type="submit">Go</button></form></div>`;
}
function pagerHtml(selfBase, qq, page, hasMore, maxPage) {
  maxPage = Math.max(1, maxPage | 0 || 99);
  const link = (p, label, cls) => `<a class="pg${cls ? " " + cls : ""}" href="${escHtml(selfBase + "?q=" + encodeURIComponent(qq) + (p > 1 ? "&p=" + p : ""))}">${label}</a>`;
  const lo = Math.max(1, page - 2);
  const hi = hasMore ? page + 2 : page;
  let h = '<div class="pager">';
  if (page > 1) h += link(page - 1, "&larr; Prev");
  if (lo > 1) h += link(1, "1") + '<span class="gap">&hellip;</span>';
  for (let p = lo; p <= hi && p <= maxPage; p++) h += link(p, String(p), p === page ? "cur" : "");
  if (hasMore) h += link(page + 1, "Next &rarr;");
  return h + "</div>";
}
// When YouTube answers a watch/search/home fetch with its bot wall
// (google.com/sorry, consent) instead of the page, don't serve the broken
// wall: render our own page. For videos the nocookie embed still plays, since
// it streams from the viewer's own IP rather than the proxy's.
function youTubeVideoId(target) {
  try {
    const h = target.hostname.toLowerCase();
    if (h === "youtu.be") {
      const id = target.pathname.split("/")[1] || "";
      return /^[A-Za-z0-9_-]{11}$/.test(id) ? id : null;
    }
    if (h === "youtube.com" || h === "www.youtube.com" || h === "m.youtube.com") {
      const p = target.pathname;
      if ((p === "/watch" || p === "/watch/") && target.searchParams.has("v")) {
        const id = target.searchParams.get("v") || "";
        return /^[A-Za-z0-9_-]{11}$/.test(id) ? id : null;
      }
      for (const prefix of ["/shorts/", "/embed/", "/live/", "/v/"]) {
        if (p.startsWith(prefix)) {
          const id = p.slice(prefix.length).split("/")[0].split("?")[0];
          return /^[A-Za-z0-9_-]{11}$/.test(id) ? id : null;
        }
      }
    }
  } catch (e) {}
  return null;
}
function isYouTubeWallBody(html) {
  return /unusual traffic/i.test(html) && /sorry|recaptcha/i.test(html);
}
async function youTubeWallPage(target, url) {
  const selfBase = url.origin + url.pathname;
  const vid = youTubeVideoId(target);
  let title = vid ? ("YouTube video " + vid) : "YouTube", author = "";
  if (vid) {
    try {
      const ctrl = new AbortController();
      const to = setTimeout(() => ctrl.abort(), 8000);
      const r = await fetch("https://www.youtube.com/oembed?url=" + encodeURIComponent("https://www.youtube.com/watch?v=" + vid) + "&format=json", {
        headers: { "User-Agent": "Mozilla/5.0 PrometheusProxy/1.0" },
        signal: ctrl.signal,
      });
      clearTimeout(to);
      if (r.ok) {
        const j = await r.json();
        if (j && j.title) title = String(j.title).slice(0, 150);
        if (j && j.author_name) author = String(j.author_name).slice(0, 100);
      }
    } catch (e) {}
  }
  const player = vid
    ? `<div class="player"><iframe src="https://www.youtube-nocookie.com/embed/${escHtml(vid)}" allowfullscreen allow="accelerometer; autoplay; clipboard-write; encrypted-media; gyroscope; picture-in-picture"></iframe></div>`
    : "";
  const page = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">`
    + `<meta name="viewport" content="width=device-width,initial-scale=1">`
    + `<title>${escHtml(title)} - Prometheus</title>`
    + `<style>body{background:#0a0f0a;color:#c9e6c9;font-family:system-ui,sans-serif;margin:0;padding:24px}`
    + chromeCss()
    + `.wrap{max-width:860px;margin:0 auto}h1{color:#e6f5e6;font-size:18px;margin:0 0 4px}.by{color:#4ade80;font-size:13px;margin-bottom:12px}`
    + `.note{background:#221a0e;border:1px solid #7f5c2d;color:#e0c890;font-size:13px;border-radius:8px;padding:10px 14px;margin-bottom:14px;line-height:1.5}`
    + `.player{position:relative;padding-top:56.25%;border-radius:12px;overflow:hidden;border:1px solid #1f5c2e;background:#000;margin-bottom:14px}`
    + `.player iframe{position:absolute;top:0;left:0;width:100%;height:100%;border:0}`
    + `.row{display:flex;gap:12px;margin-top:16px;flex-wrap:wrap}`
    + `a.btn{padding:10px 18px;border-radius:8px;text-decoration:none;font-weight:600;font-size:14px}`
    + `a.go{background:#16a34a;color:#fff}a.out{border:1px solid #1f5c2e;color:#4ade80}</style></head>`
    + `<body><div class="wrap">${homeBar(selfBase, "")}`
    + `<h1>${escHtml(title)}</h1>`
    + (author ? `<div class="by">${escHtml(author)}</div>` : "")
    + `<div class="note">YouTube is rate-limiting this proxy right now, so its own page would only show a bot-check that can&apos;t complete here.${vid ? " Playing the video directly instead &mdash; playback streams from your connection, not the proxy." : ""}</div>`
    + player
    + `<div class="row"><a class="btn go" href="${escHtml(url.href)}">Try again through the proxy</a>`
    + `<a class="btn out" href="${escHtml(target.toString())}" target="_blank" rel="noopener">Open on YouTube</a></div>`
    + `</div><script>try{parent.postMessage({prometheus:"nav",home:false,url:${safeJsonForScript(target.toString())}},"*")}catch(e){}</script></body></html>`;
  return new Response(page, { status: 200, headers: { "content-type": "text/html; charset=utf-8", "Access-Control-Allow-Origin": "*" } });
}
function extractYtSearchItems(html) {
  const out = [];
  const seen = new Set();
  const re = /"videoRenderer":\{"videoId":"([A-Za-z0-9_-]{11})"/g;
  const unq = (x) => { try { return JSON.parse('"' + x + '"'); } catch (e) { return x; } };
  let m;
  while ((m = re.exec(html)) && out.length < 25) {
    const id = m[1];
    if (seen.has(id)) continue;
    let sliceEnd = html.indexOf('"videoRenderer":{"videoId"', m.index + 50);
    if (sliceEnd < 0 || sliceEnd - m.index > 15000) sliceEnd = m.index + 15000;
    const slice = html.slice(m.index, sliceEnd);
    const t = slice.match(/"title":\{"runs":\[{"text":"((?:[^"\\]|\\.)*)"/);
    if (!t) continue;
    const title = unq(t[1]);
    if (!title) continue;
    seen.add(id);
    let ch = "";
    const lb = slice.match(/"longBylineText":\{"runs":\[{"text":"((?:[^"\\]|\\.)*)"/) || slice.match(/"shortBylineText":\{"runs":\[{"text":"((?:[^"\\]|\\.)*)"/);
    if (lb) ch = unq(lb[1]).slice(0, 80);
    let views = "";
    const vc = slice.match(/"viewCountText":\{"simpleText":"((?:[^"\\]|\\.)*)"/);
    if (vc) views = unq(vc[1]).slice(0, 60);
    let dur = "";
    const li = slice.indexOf('"lengthText":');
    if (li >= 0) {
      const lm = slice.slice(li, li + 500).match(/"simpleText":"((?:[^"\\]|\\.)*)"/);
      if (lm) dur = unq(lm[1]).slice(0, 20);
    }
    let thumb = "https://i.ytimg.com/vi/" + id + "/mqdefault.jpg";
    const th = slice.match(/"url":"(https:\/\/i\.ytimg\.com\/vi\/[^"]+)"/);
    if (th) thumb = unq(th[1]);
    let avatar = "";
    const av = slice.match(/"channelThumbnailWithLinkRenderer":\{"thumbnail":\{"thumbnails":\[{"url":"((?:[^"\\]|\\.)*)"/);
    if (av) avatar = unq(av[1]).replace(/\/s\d+(-c)?\//, "/s88-c/");
    let published = "";
    const pt = slice.match(/"publishedTimeText":\{"simpleText":"((?:[^"\\]|\\.)*)"/);
    if (pt) published = unq(pt[1]).slice(0, 40);
    const ob = slice.match(/"ownerBadges":\[.{0,600}?BADGE_STYLE_TYPE_VERIFIED/);
    const verified = !!ob;
    const live = /"label":"LIVE"|"style":"LIVE"/.test(slice.slice(0, 1200));
    let desc = "";
    const di = slice.indexOf('"descriptionSnippet"');
    if (di >= 0) {
      const parts = [];
      const seg = slice.slice(di, di + 900);
      const rm = seg.matchAll(/"text":"((?:[^"\\]|\\.)*)"/g);
      for (const r of rm) { parts.push(unq(r[1])); if (parts.join(" ").length > 220) break; }
      desc = parts.join(" ").slice(0, 240);
    }
    out.push({ url: "https://www.youtube.com/watch?v=" + id, title: title.slice(0, 120), desc, dur, views, ch, thumb, avatar, published, verified, live });
  }
  return out;
}

function hasYtVideos(html) {
  const m = html.match(/"videoRenderer":\{"videoId":"[A-Za-z0-9_-]{11}"/g);
  return (m ? m.length : 0) >= 3;
}
async function braveVideos(query, env, count) {
  try {
    const ctrl = new AbortController();
    const to = setTimeout(() => ctrl.abort(), 12000);
    const r = await fetch("https://api.search.brave.com/res/v1/videos/search?q=" + encodeURIComponent(query) + "&count=" + (count || 20), {
      headers: { "Accept": "application/json", "X-Subscription-Token": env.BRAVE_KEY },
      signal: ctrl.signal,
    });
    clearTimeout(to);
    if (!r.ok) return [];
    const j = await r.json();
    const raw = (j && Array.isArray(j.results)) ? j.results : [];
    return raw.filter((x) => x && typeof x.url === "string").map((x) => {
      let id = "";
      const m = String(x.url).match(/[?&]v=([A-Za-z0-9_-]{11})/);
      if (m) id = m[1];
      let thumb = (x.thumbnail && x.thumbnail.src) || "";
      if (!thumb && id) thumb = "https://i.ytimg.com/vi/" + id + "/mqdefault.jpg";
      const v = x.video || {};
      return {
        url: x.url,
        title: String(x.title || x.url).slice(0, 120),
        desc: String(x.description || "").slice(0, 200),
        dur: String(v.duration || ""),
        views: typeof v.views === "number" ? v.views.toLocaleString("en-US") : "",
        ch: String((v.author && v.author.name) || v.creator || ""),
        thumb: String(thumb),
      };
    });
  } catch (e) { return []; }
}
function formatRelDate(iso) {
  if (!iso) return "";
  try {
    const diff = Math.max(0, Date.now() - Date.parse(iso));
    const mins = Math.floor(diff / 60000);
    if (mins < 60) return mins <= 1 ? "just now" : mins + "m ago";
    const hrs = Math.floor(mins / 60);
    if (hrs < 24) return hrs + "h ago";
    const days = Math.floor(hrs / 24);
    if (days < 30) return days + "d ago";
    const mos = Math.floor(days / 30);
    if (mos < 12) return mos + "mo ago";
    return Math.floor(mos / 12) + "y ago";
  } catch (e) { return ""; }
}
async function fetchSignedInYouTubeFeed(session, view) {
  const hdrs = { "Authorization": "Bearer " + session.access_token };
  const apiGet = async (ep) => {
    const r = await fetch("https://www.googleapis.com/youtube/v3/" + ep, { headers: hdrs });
    const j = await r.json().catch(() => null);
    if (!r.ok) {
      const msg = (j && j.error && j.error.message) ? j.error.message : ("YouTube API error " + r.status);
      return { ok: false, error: msg, data: null };
    }
    return { ok: true, error: "", data: j };
  };
  if (view === "playlists") {
    const res = await apiGet("playlists?part=snippet,contentDetails&mine=true&maxResults=24");
    if (!res.ok) return { items: [], error: res.error };
    const items = (res.data.items || []).map((p) => {
      const sn = p.snippet || {};
      const cnt = p.contentDetails && typeof p.contentDetails.itemCount === "number" ? (p.contentDetails.itemCount + " videos") : "Playlist";
      const thumb = (sn.thumbnails && ((sn.thumbnails.medium && sn.thumbnails.medium.url) || (sn.thumbnails.high && sn.thumbnails.high.url) || (sn.thumbnails.default && sn.thumbnails.default.url))) || "";
      return {
        url: "https://www.youtube.com/playlist?list=" + encodeURIComponent(p.id),
        title: sn.title || "Playlist",
        ch: sn.channelTitle || "Your playlist",
        meta: cnt,
        thumb,
        badge: cnt,
      };
    });
    return { items, error: "" };
  }
  if (view === "liked" || view === "you") {
    const res = await apiGet("videos?part=snippet&myRating=like&maxResults=24");
    if (!res.ok) return { items: [], error: res.error };
    const items = (res.data.items || []).map((v) => {
      const sn = v.snippet || {};
      const thumb = (sn.thumbnails && ((sn.thumbnails.medium && sn.thumbnails.medium.url) || (sn.thumbnails.high && sn.thumbnails.high.url) || (sn.thumbnails.default && sn.thumbnails.default.url))) || ("https://i.ytimg.com/vi/" + v.id + "/mqdefault.jpg");
      return {
        url: "https://www.youtube.com/watch?v=" + encodeURIComponent(v.id),
        title: sn.title || "Video",
        ch: sn.channelTitle || "",
        meta: formatRelDate(sn.publishedAt),
        thumb,
        badge: "",
      };
    });
    return { items, error: "" };
  }
  // Home & Subscriptions: latest uploads from subscribed channels
  const subsRes = await apiGet("subscriptions?part=snippet&mine=true&maxResults=12&order=relevance");
  if (!subsRes.ok) return { items: [], error: subsRes.error };
  const subs = (subsRes.data.items || []);
  const chIds = [];
  for (const s of subs) {
    const cid = s && s.snippet && s.snippet.resourceId && s.snippet.resourceId.channelId;
    if (cid && cid.startsWith("UC") && chIds.length < 8) chIds.push(cid);
  }
  const all = [];
  const seen = new Set();
  if (chIds.length) {
    const plResults = await Promise.all(
      chIds.map((cid) => apiGet("playlistItems?part=snippet&playlistId=" + encodeURIComponent("UU" + cid.slice(2)) + "&maxResults=3").catch(() => ({ ok: false })))
    );
    for (const pr of plResults) {
      if (!pr || !pr.ok || !pr.data) continue;
      for (const it of (pr.data.items || [])) {
        const sn = it.snippet || {};
        const vid = sn.resourceId && sn.resourceId.videoId;
        if (!vid || seen.has(vid)) continue;
        seen.add(vid);
        const thumb = (sn.thumbnails && ((sn.thumbnails.medium && sn.thumbnails.medium.url) || (sn.thumbnails.high && sn.thumbnails.high.url) || (sn.thumbnails.default && sn.thumbnails.default.url))) || ("https://i.ytimg.com/vi/" + vid + "/mqdefault.jpg");
        all.push({
          url: "https://www.youtube.com/watch?v=" + encodeURIComponent(vid),
          title: sn.title || "Video",
          ch: sn.videoOwnerChannelTitle || sn.channelTitle || "",
          meta: formatRelDate(sn.publishedAt),
          ts: Date.parse(sn.publishedAt || "") || 0,
          thumb,
          badge: "",
        });
      }
    }
    all.sort((a, b) => b.ts - a.ts);
  }
  if (!all.length && view === "home") {
    const liked = await fetchSignedInYouTubeFeed(session, "liked");
    if (liked.items.length) return liked;
  }
  return { items: all.slice(0, 24), error: "" };
}
function ytAuthHeaderSlot(url, selfBase, authCtx) {
  const prof = authCtx && authCtx.profile;
  if (prof) {
    const name = prof.title || prof.handle || "Signed in";
    const av = prof.avatar
      ? `<img class="uav" src="${escHtml(px(selfBase, prof.avatar))}" alt="" onerror="this.style.display='none'">`
      : `<span class="uav0">${escHtml(name.charAt(0).toUpperCase())}</span>`;
    return `<a class="userpill" href="${escHtml(px(selfBase, "https://www.youtube.com/feed/you"))}" title="${escHtml(name)}">${av}<span>${escHtml(name)}</span></a>`;
  }
  return `<a class="signin" href="${escHtml(url.origin + "/auth/google")}" onclick="try{parent.postMessage({prometheus:'signin'},'*')}catch(e){};return window.self===window.top;" title="Sign in"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="8" r="4"/><path d="M4 21c0-4 3.6-6.5 8-6.5s8 2.5 8 6.5"/></svg><span>Sign in</span></a>`;
}
function youTubeHomePage(url, authCtx, feedData, view) {
  view = view || "home";
  const selfBase = url.origin + url.pathname;
  const ytHome = px(selfBase, "https://www.youtube.com/");
  const ytSubs = px(selfBase, "https://www.youtube.com/feed/subscriptions");
  const ytYou = px(selfBase, "https://www.youtube.com/feed/you");
  const ytPlaylists = px(selfBase, "https://www.youtube.com/feed/playlists");
  const topic = (label) => px(selfBase, "https://www.youtube.com/results?search_query=" + encodeURIComponent(label));
  const hasApi = !!(authCtx && authCtx.hasApi);
  const prof = authCtx && authCtx.profile;
  const items = (feedData && Array.isArray(feedData.items)) ? feedData.items : [];
  const apiErr = (feedData && feedData.error) ? feedData.error : "";

  let mainBody = "";
  if (hasApi && items.length) {
    const cards = items.map((it) =>
      `<a class="card" href="${escHtml(px(selfBase, it.url))}">`
      + `<span class="cth">${it.thumb ? `<img loading="lazy" src="${escHtml(px(selfBase, it.thumb))}" alt="">` : ""}`
      + (it.badge ? `<span class="cdu">${escHtml(it.badge)}</span>` : "") + `</span>`
      + `<span class="cti">${escHtml(it.title)}</span>`
      + `<span class="cme">${escHtml([it.ch, it.meta].filter(Boolean).join(" \u2022 "))}</span></a>`
    ).join("");
    const heading = view === "subs" ? "Subscriptions" : (view === "playlists" ? "Your Playlists" : (view === "liked" || view === "you" ? "Liked Videos" : "Home"));
    mainBody = `<div class="feedwrap"><div class="feedhdr"><h2>${escHtml(heading)}</h2><span class="feedsub">Loaded from your Google YouTube account</span></div><div class="ytgrid">${cards}</div></div>`;
  } else if (hasApi) {
    mainBody = `<div class="nudge">`
      + `<h1>${apiErr ? "Couldn't load YouTube feed" : "No videos in this feed yet"}</h1>`
      + `<p>${escHtml(apiErr || "Subscribe to channels or like videos on YouTube, or use the search bar above to explore.")}</p>`
      + `</div>`;
  } else if (prof) {
    mainBody = `<div class="nudge">`
      + `<h1>Signed in as ${escHtml(prof.title || prof.handle || "Google Account")}</h1>`
      + `<p style="margin-bottom:18px">Connect YouTube Data access so Prometheus can load your subscriptions, liked videos, and playlists right here.</p>`
      + `<a class="cta" href="${escHtml(url.origin + "/auth/google")}" onclick="try{parent.postMessage({prometheus:'signin'},'*')}catch(e){};return window.self===window.top;">Connect YouTube Feed</a>`
      + `</div>`;
  } else {
    mainBody = `<div class="nudge">`
      + `<svg width="140" height="140" viewBox="0 0 140 140" aria-hidden="true"><circle cx="70" cy="70" r="62" fill="#212121"/><rect x="42" y="52" width="44" height="32" rx="8" fill="#717171"/><polygon points="62,60 62,76 76,68" fill="#212121"/><circle cx="98" cy="92" r="10" fill="none" stroke="#717171" stroke-width="4"/><line x1="105" y1="99" x2="116" y2="110" stroke="#717171" stroke-width="4" stroke-linecap="round"/></svg>`
      + `<h1>Try searching to get started</h1>`
      + `<p>Start watching videos to help us build a feed of videos that you'll love.</p>`
      + `</div>`;
  }

  const feedChips = hasApi
    ? `<a class="chip${view === "home" ? " on" : ""}" href="${escHtml(ytHome)}">Home</a>`
      + `<a class="chip${view === "subs" ? " on" : ""}" href="${escHtml(ytSubs)}">Subscriptions</a>`
      + `<a class="chip${view === "liked" || view === "you" ? " on" : ""}" href="${escHtml(ytYou)}">Liked</a>`
      + `<a class="chip${view === "playlists" ? " on" : ""}" href="${escHtml(ytPlaylists)}">Playlists</a>`
    : `<span class="chip on">All</span>`;

  const page = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">`
    + `<meta name="viewport" content="width=device-width,initial-scale=1">`
    + `<title>YouTube - Prometheus</title>`
    + `<style>html,body{background:#0f0f0f;color:#f1f1f1;font-family:Roboto,Arial,sans-serif;margin:0;padding:0}`
    + `.mh{position:sticky;top:0;z-index:20;background:#0f0f0f;display:flex;align-items:center;gap:12px;padding:0 16px;height:56px}`
    + `.mh .burger{color:#f1f1f1;text-decoration:none;font-size:20px;padding:8px}`
    + `.mh .logo{display:flex;align-items:center;gap:5px;text-decoration:none;flex:none}`
    + `.mh .play{width:30px;height:21px;background:#f03;border-radius:6px;position:relative;flex:none}`
    + `.mh .play:after{content:"";position:absolute;left:12px;top:5px;border-left:9px solid #fff;border-top:5.5px solid transparent;border-bottom:5.5px solid transparent}`
    + `.mh .word{color:#f1f1f1;font-weight:700;font-size:18px;letter-spacing:-.5px}`
    + `.mh form{flex:1;display:flex;justify-content:center}`
    + `.mh .sbox{display:flex;flex:1;max-width:640px}`
    + `.mh input{flex:1;background:#121212;border:1px solid #303030;border-right:0;border-radius:20px 0 0 20px;color:#f1f1f1;font-size:15px;padding:9px 16px;outline:none;min-width:0}`
    + `.mh input:focus{border-color:#1c62b9}`
    + `.mh button{background:#222;border:1px solid #303030;border-radius:0 20px 20px 0;color:#f1f1f1;font-size:16px;padding:0 22px;cursor:pointer}`
    + `.mh .ric{color:#f1f1f1;text-decoration:none;font-size:18px;padding:8px;flex:none}`
    + `.mh .signin{display:flex;align-items:center;gap:8px;color:#3ea6ff;border:1px solid #303030;background:transparent;border-radius:18px;font-size:14px;font-weight:500;padding:8px 14px;text-decoration:none;white-space:nowrap;flex:none}`
    + `.mh .userpill{display:flex;align-items:center;gap:8px;color:#f1f1f1;border:1px solid #303030;background:#1a1a1a;border-radius:18px;font-size:13px;font-weight:500;padding:4px 12px 4px 5px;text-decoration:none;white-space:nowrap;flex:none;max-width:200px}`
    + `.mh .userpill span{overflow:hidden;text-overflow:ellipsis}`
    + `.mh .uav{width:26px;height:26px;border-radius:50%;object-fit:cover;flex:none}`
    + `.mh .uav0{width:26px;height:26px;border-radius:50%;background:#16a34a;color:#fff;font-weight:700;display:inline-flex;align-items:center;justify-content:center;font-size:12px;flex:none}`
    + `.chips{position:sticky;top:56px;z-index:19;background:#0f0f0f;display:flex;gap:10px;padding:10px 24px;overflow-x:auto}`
    + `.chip{background:#272727;color:#f1f1f1;text-decoration:none;font-size:13px;font-weight:500;padding:7px 12px;border-radius:8px;white-space:nowrap;flex:none}`
    + `.chip.on{background:#f1f1f1;color:#0f0f0f}`
    + `.body{display:flex;max-width:1380px;margin:0 auto}`
    + `.rail{width:72px;flex:none;display:flex;flex-direction:column;align-items:center;gap:4px;padding:12px 0}`
    + `.rail a{display:flex;flex-direction:column;align-items:center;gap:5px;color:#f1f1f1;text-decoration:none;font-size:10px;padding:12px 0;width:64px;border-radius:10px}`
    + `.rail a:hover,.rail a.on{background:#272727}`
    + `.rail .gi{font-size:19px;line-height:1}`
    + `.col{flex:1;min-width:0;padding:16px 24px 40px;display:flex;justify-content:center}`
    + `.feedwrap{width:100%}.feedhdr{display:flex;align-items:baseline;justify-content:space-between;gap:12px;margin:0 0 16px;flex-wrap:wrap}`
    + `.feedhdr h2{margin:0;font-size:18px;font-weight:600;color:#f1f1f1}.feedsub{font-size:12px;color:#aaa}`
    + `.ytgrid{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:20px 16px}`
    + `a.card{display:flex;flex-direction:column;text-decoration:none;color:#f1f1f1;min-width:0}`
    + `.cth{position:relative;display:block;border-radius:12px;overflow:hidden;background:#181818;aspect-ratio:16/9;margin-bottom:10px}`
    + `.cth img{width:100%;height:100%;object-fit:cover;display:block}`
    + `.cdu{position:absolute;right:6px;bottom:6px;background:rgba(0,0,0,.82);color:#fff;font-size:11px;padding:2px 6px;border-radius:4px;font-weight:500}`
    + `.cti{font-size:14px;font-weight:500;line-height:1.4;color:#f1f1f1;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;margin-bottom:4px}`
    + `.cme{font-size:12px;color:#aaa;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}`
    + `.nudge{max-width:420px;text-align:center;padding:64px 16px}`
    + `.nudge h1{color:#f1f1f1;font-size:20px;margin:22px 0 8px;font-weight:500}`
    + `.nudge p{color:#aaa;font-size:13px;line-height:1.6;margin:0}`
    + `.cta{display:inline-block;padding:10px 18px;border-radius:20px;background:#3ea6ff;color:#0f0f0f;font-weight:600;font-size:14px;text-decoration:none}`
    + `@media(max-width:640px){.rail{display:none}.mh .word{display:none}}</style></head>`
    + `<body><header class="mh"><a class="burger" href="${escHtml(ytHome)}" title="Menu">&#9776;</a>`
    + `<a class="logo" href="${escHtml(ytHome)}" title="YouTube home"><span class="play"></span><span class="word">YouTube</span></a>`
    + `<form action="${escHtml(selfBase)}" method="get"><div class="sbox"><input name="ytq" value="" autocomplete="off" aria-label="Search"><button type="submit" title="Search">&#128269;</button></div></form>`
    + `<a class="ric" href="${escHtml(ytHome)}" title="More">&#8942;</a>`
    + ytAuthHeaderSlot(url, selfBase, authCtx) + `</header>`
    + `<div class="chips">${feedChips}`
    + ["Music","Gaming","News","Podcasts","Live","Movies"].map((t) => `<a class="chip" href="${escHtml(topic(t))}">${t}</a>`).join("") + `</div>`
    + `<div class="body"><nav class="rail">`
    + `<a class="${view === "home" ? "on" : ""}" href="${escHtml(ytHome)}"><span class="gi">&#8962;</span><span>Home</span></a>`
    + `<a href="${escHtml(px(selfBase, "https://www.youtube.com/shorts/"))}"><span class="gi">&#9889;</span><span>Shorts</span></a>`
    + `<a class="${view === "subs" ? "on" : ""}" href="${escHtml(ytSubs)}"><span class="gi">&#9783;</span><span>Subs</span></a>`
    + `<a class="${view === "you" || view === "liked" || view === "playlists" ? "on" : ""}" href="${escHtml(ytYou)}"><span class="gi">&#9733;</span><span>You</span></a></nav>`
    + `<main class="col">${mainBody}</main></div>`
    + `<script>try{parent.postMessage({prometheus:"nav",home:false,title:"YouTube",url:${safeJsonForScript(url.href)}},"*")}catch(e){}</script></body></html>`;
  const headers = new Headers({ "content-type": "text/html; charset=utf-8", "Access-Control-Allow-Origin": "*", "Cache-Control": "no-store" });
  if (authCtx && authCtx.refreshedCookie) headers.append("Set-Cookie", authCtx.refreshedCookie);
  return new Response(page, { status: 200, headers });
}
function youTubeGridPage(items, qq, url, estTotal, sourceLabel, authCtx) {
  const selfBase = url.origin + url.pathname;
  const ytHome = px(selfBase, "https://www.youtube.com/");
  const sp = url.searchParams.get("sp") || "";
  const chip = (label, val) => {
    const active = (val === "" && !sp) || (val !== "" && sp.indexOf(val.split("=")[1].slice(0, 6)) === 0);
    const href = px(selfBase, "https://www.youtube.com/results?search_query=" + encodeURIComponent(qq) + (val ? "&" + val : ""));
    return `<a class="chip${active ? " on" : ""}" href="${escHtml(href)}">${label}</a>`;
  };
  const rows = items.map((it) =>
    `<a class="row" href="${escHtml(px(selfBase, it.url))}">`
    + `<span class="th">${it.thumb ? `<img loading="lazy" src="${escHtml(it.thumb)}" alt="">` : ""}`
    + (it.live ? `<span class="du live">LIVE</span>` : (it.dur ? `<span class="du">${escHtml(it.dur)}</span>` : "")) + `</span>`
    + `<span class="in"><span class="ti">${escHtml(it.title)}</span>`
    + `<span class="meta">${escHtml([it.views, it.published].filter(Boolean).join(" \u2022 "))}</span>`
    + `<span class="ch">${it.avatar ? `<img class="av" loading="lazy" src="${escHtml(it.avatar)}" alt="">` : `<span class="av0"></span>`}<span>${escHtml(it.ch)}${it.verified ? " \u2713" : ""}</span></span>`
    + (it.desc ? `<span class="de">${escHtml(it.desc)}</span>` : "") + `</span></a>`).join("");
  const range = items.length ? `<div class="est">${estTotal ? "About " + escHtml(Number(estTotal).toLocaleString("en-US")) + " results" : ""}${sourceLabel && sourceLabel !== "YouTube" ? " &middot; via " + escHtml(sourceLabel) : ""}</div>` : "";
  const page = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">`
    + `<meta name="viewport" content="width=device-width,initial-scale=1">`
    + `<title>${escHtml(qq)} - YouTube - Prometheus</title>`
    + `<style>html,body{background:#0f0f0f;color:#f1f1f1;font-family:Roboto,Arial,sans-serif;margin:0;padding:0}`
    + `.mh{position:sticky;top:0;z-index:20;background:#0f0f0f;display:flex;align-items:center;gap:16px;padding:0 16px;height:56px}`
    + `.mh .burger{color:#f1f1f1;text-decoration:none;font-size:20px;padding:8px}`
    + `.mh .logo{display:flex;align-items:center;gap:5px;text-decoration:none;flex:none}`
    + `.mh .play{width:30px;height:21px;background:#f03;border-radius:6px;position:relative;flex:none}`
    + `.mh .play:after{content:"";position:absolute;left:12px;top:5px;border-left:9px solid #fff;border-top:5.5px solid transparent;border-bottom:5.5px solid transparent}`
    + `.mh .word{color:#f1f1f1;font-weight:700;font-size:18px;letter-spacing:-.5px}`
    + `.mh form{flex:1;display:flex;justify-content:center}`
    + `.mh .sbox{display:flex;flex:1;max-width:640px}`
    + `.mh input{flex:1;background:#121212;border:1px solid #303030;border-right:0;border-radius:20px 0 0 20px;color:#f1f1f1;font-size:15px;padding:9px 16px;outline:none;min-width:0}`
    + `.mh input:focus{border-color:#1c62b9}`
    + `.mh button{background:#222;border:1px solid #303030;border-radius:0 20px 20px 0;color:#f1f1f1;font-size:16px;padding:0 22px;cursor:pointer}`
    + `.mh .ric{color:#f1f1f1;text-decoration:none;font-size:18px;padding:8px;flex:none}`
    + `.mh .signin{display:flex;align-items:center;gap:8px;color:#3ea6ff;border:1px solid #303030;background:transparent;border-radius:18px;font-size:14px;font-weight:500;padding:8px 14px;text-decoration:none;white-space:nowrap;flex:none}`
    + `.mh .userpill{display:flex;align-items:center;gap:8px;color:#f1f1f1;border:1px solid #303030;background:#1a1a1a;border-radius:18px;font-size:13px;font-weight:500;padding:4px 12px 4px 5px;text-decoration:none;white-space:nowrap;flex:none;max-width:200px}`
    + `.mh .userpill span{overflow:hidden;text-overflow:ellipsis}`
    + `.mh .uav{width:26px;height:26px;border-radius:50%;object-fit:cover;flex:none}`
    + `.mh .uav0{width:26px;height:26px;border-radius:50%;background:#16a34a;color:#fff;font-weight:700;display:inline-flex;align-items:center;justify-content:center;font-size:12px;flex:none}`
    + `.mh .avp{width:30px;height:30px;border-radius:50%;background:#4ade80;color:#062b15;font-weight:800;display:flex;align-items:center;justify-content:center;text-decoration:none;flex:none;font-size:15px}`
    + `.chips{position:sticky;top:56px;z-index:19;background:#0f0f0f;display:flex;gap:10px;padding:10px 24px;border-bottom:1px solid #272727;overflow-x:auto}`
    + `.chip{background:#272727;color:#f1f1f1;text-decoration:none;font-size:13px;font-weight:500;padding:7px 12px;border-radius:8px;white-space:nowrap;flex:none}`
    + `.chip.on{background:#f1f1f1;color:#0f0f0f}`
    + `.body{display:flex;max-width:1280px;margin:0 auto}`
    + `.rail{width:72px;flex:none;display:flex;flex-direction:column;align-items:center;gap:4px;padding:12px 0}`
    + `.rail a{display:flex;flex-direction:column;align-items:center;gap:5px;color:#f1f1f1;text-decoration:none;font-size:10px;padding:12px 0;width:64px;border-radius:10px}`
    + `.rail a:hover{background:#272727}`
    + `.rail .gi{font-size:19px;line-height:1}`
    + `.col{flex:1;min-width:0;padding:16px 24px 40px}`
    + `.est{color:#aaa;font-size:12px;margin:2px 0 14px}`
    + `.row{display:flex;gap:14px;text-decoration:none;color:#f1f1f1;margin-bottom:22px}`
    + `.th{position:relative;flex:none;width:min(360px,38vw);border-radius:12px;overflow:hidden;background:#000;aspect-ratio:16/9;align-self:flex-start}`
    + `.th img{width:100%;height:100%;object-fit:cover;display:block}`
    + `.du{position:absolute;right:6px;bottom:6px;background:rgba(0,0,0,.8);color:#fff;font-size:12px;padding:2px 5px;border-radius:4px;font-weight:500}`
    + `.du.live{background:#c00}`
    + `.ti{display:block;color:#f1f1f1;font-size:16px;font-weight:400;line-height:1.4;margin-bottom:5px}`
    + `.meta{display:block;color:#aaa;font-size:12px;margin-bottom:8px}`
    + `.ch{display:flex;align-items:center;gap:8px;color:#aaa;font-size:12px;margin-bottom:8px}`
    + `.av{width:24px;height:24px;border-radius:50%;object-fit:cover;flex:none}`
    + `.av0{width:24px;height:24px;border-radius:50%;background:#333;flex:none}`
    + `.de{display:block;color:#aaa;font-size:12px;line-height:1.5;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden}`
    + `@media(max-width:640px){.rail{display:none}.mh .word{display:none}.row{flex-direction:column}.th{width:100%}}</style></head>`
    + `<body><header class="mh"><a class="burger" href="${escHtml(ytHome)}" title="Menu">&#9776;</a>`
    + `<a class="logo" href="${escHtml(ytHome)}" title="YouTube home"><span class="play"></span><span class="word">YouTube</span></a>`
    + `<form action="${escHtml(selfBase)}" method="get"><div class="sbox"><input name="ytq" value="${escHtml(qq)}" autocomplete="off" aria-label="Search"><button type="submit" title="Search">&#128269;</button></div></form>`
    + `<a class="ric" href="${escHtml(ytHome)}" title="Upload">&#8593;</a><a class="ric" href="${escHtml(ytHome)}" title="Notifications">&#128276;</a>`
    + ytAuthHeaderSlot(url, selfBase, authCtx) + `</header>`
    + `<div class="chips">${chip("All", "")}${chip("Videos", "sp=EgIQAQ%3D%3D")}${chip("Channels", "sp=EgIQAg%3D%3D")}${chip("Playlists", "sp=EgIQAw%3D%3D")}</div>`
    + `<div class="body"><nav class="rail">`
    + `<a href="${escHtml(ytHome)}"><span class="gi">&#8962;</span><span>Home</span></a>`
    + `<a href="${escHtml(px(selfBase, "https://www.youtube.com/feed/trending"))}"><span class="gi">&#9889;</span><span>Trending</span></a>`
    + `<a href="${escHtml(px(selfBase, "https://www.youtube.com/feed/subscriptions"))}"><span class="gi">&#9783;</span><span>Subs</span></a>`
    + `<a href="${escHtml(px(selfBase, "https://www.youtube.com/feed/you"))}"><span class="gi">&#9733;</span><span>You</span></a></nav>`
    + `<main class="col">${range}<div class="list">${rows || "<p>No video results found.</p>"}</div></main></div>`
    + `<script>try{parent.postMessage({prometheus:"nav",home:false,title:${safeJsonForScript(qq + " - YouTube")},url:${safeJsonForScript(url.href)}},"*")}catch(e){}</script></body></html>`;
  return new Response(page, { status: 200, headers: { "content-type": "text/html; charset=utf-8", "Access-Control-Allow-Origin": "*" } });
}

function escHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
}
function isDDGChallenge(html) {
  return html.includes("anomaly-modal") || html.includes("anomaly.js");
}
function challengeResponse(query, tryHref, directHref, selfBase) {
  const q = query ? `<p>Query: <code>${escHtml(query)}</code></p>` : "";
  const page = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">`
    + `<meta name="viewport" content="width=device-width,initial-scale=1">`
    + `<title>Search flagged as automated</title>`
    + `<style>body{background:#0a0f0a;color:#c9e6c9;font-family:system-ui,sans-serif;display:flex;min-height:100vh;margin:0;align-items:center;justify-content:flex-start;flex-direction:column;padding:24px 12px}`
    + `.card{max-width:560px;padding:32px;border:1px solid #1f5c2e;border-radius:12px;background:#0e160e}`
    + `h1{color:#4ade80;font-size:20px;margin:0 0 12px}p{line-height:1.5;font-size:14px}`
    + `code{background:#1a2b1a;padding:2px 6px;border-radius:4px;word-break:break-all}`
    + `.row{display:flex;gap:12px;margin-top:20px;flex-wrap:wrap}`
    + `a.btn{padding:10px 18px;border-radius:8px;text-decoration:none;font-weight:600;font-size:14px}`
    + `a.go{background:#16a34a;color:#fff}a.out{border:1px solid #1f5c2e;color:#4ade80}</style></head>`
    + `<body><div style="width:100%;max-width:560px">${homeBar(selfBase, query || "")}</div><div class="card"><h1>DuckDuckGo flagged this search as automated</h1>`
    + `${q}<p>DuckDuckGo bot-checks traffic from shared proxy servers, and its picture challenge `
    + `can&apos;t complete through one (the images and check-tokens belong to the proxy&apos;s session, not your browser). `
    + `Your query is intact &mdash; retry it, or run it directly on DuckDuckGo:</p>`
    + `<div class="row"><a class="btn go" href="${escHtml(tryHref)}">Try the search again</a>`
    + `<a class="btn out" href="${escHtml(directHref)}" target="_blank" rel="noopener">Open on DuckDuckGo directly</a></div><script>try{parent.postMessage({prometheus:"nav",home:false},"*")}catch(e){}</script>`
    + `</div></body></html>`;
  return new Response(page, { status: 200, headers: { "content-type": "text/html; charset=utf-8", "Access-Control-Allow-Origin": "*" } });
}
// Rewrite DDG search HTML so result links stay inside the proxy.
function rewriteSearchHtml(bodyText, targetBase, url) {
  const selfBase = url.origin + url.pathname;
  const toProxy = (abs) => px(selfBase, abs);
  const dec = (enc) => decodeURIComponent(String(enc).replace(/\+/g, " "));
  const target = new URL(targetBase);
  bodyText = bodyText.replace(/href="\/\/duckduckgo\.com\/html\/\?uddg=([^"&]+)"/g, (m, enc) => { try { return `href="${toProxy(dec(enc))}"`; } catch (e) { return m; } });
  bodyText = bodyText.replace(/href="\/html\/\?uddg=([^"&]+)"/g, (m, enc) => { try { return `href="${toProxy(dec(enc))}"`; } catch (e) { return m; } });
  bodyText = bodyText.replace(/href="(\/(html|lite)\/[^"]*)"/g, (m, p1) => { try { return `href="${toProxy(new URL(p1, target).toString())}"`; } catch (e) { return m; } });
  return bodyText;
}

// Google-style hosts (and a few others) redirect with a root-relative
// Location whose first segment is actually a different hostname, e.g.
// Location: /accounts.google.com/ServiceLogin?... from mail.google.com.
// Resolve those against the parent domain's root before proxying.
function resolveRedirectLocation(loc, base) {
  try {
    const u = new URL(loc, base);
    if (loc.startsWith("/") && !loc.startsWith("//")) {
      const segs = u.pathname.split("/");
      if (segs.length >= 2 && segs[1] && segs[1].indexOf(".") !== -1) {
        return new URL("https://" + segs[1] + u.pathname.slice(segs[1].length + 1) + u.search + u.hash);
      }
    }
    return u;
  } catch (e) { return loc; }
}
function proxiedPath(abs) {
  const o = (typeof abs === "string") ? new URL(abs) : abs;
  let rest = o.host + o.pathname + o.search + (o.hash || "");
  if (rest.startsWith("/")) rest = rest.slice(1);
  return (o.protocol === "http:" ? "/http/" : "/") + rest;
}
function px(base, abs) {
  return String(base).split("/").slice(0, 3).join("/") + proxiedPath(abs);
}
function targetFromPath(url) {
  try {
    const pth = url.pathname;
    if (!pth || pth === "/" || pth === "/favicon.ico" || pth === "/robots.txt") return "";
    if (pth.startsWith("/auth/") || pth === "/__prometheus_clear") return "";
    let rest = pth.slice(1);
    let proto = "https://";
    if (rest.startsWith("http/")) { proto = "http://"; rest = rest.slice(5); }
    else if (rest.startsWith("https/")) { rest = rest.slice(6); }
    const host = rest.split("/")[0].split("?")[0].split("#")[0];
    const okHost = /^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+(:\d+)?$/.test(host)
      || /^(localhost)(:\d+)?$/i.test(host)
      || /^\d{1,3}(\.\d{1,3}){3}(:\d+)?$/.test(host);
    if (!okHost) return "";
    if (host.toLowerCase().split(":")[0] === url.hostname.toLowerCase()) return "";
    return proto + rest + url.search;
  } catch (e) { return ""; }
}
export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      const h = corsCredHeaders(request);
      h.set("Access-Control-Allow-Methods", "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS");
      h.set("Access-Control-Allow-Headers", request.headers.get("Access-Control-Request-Headers") || "*");
      h.set("Access-Control-Max-Age", "86400");
      return new Response(null, { status: 204, headers: h });
    }
    const url = new URL(request.url);

    if ((request.method === "GET" || request.method === "HEAD") && url.searchParams.has("url") && !url.pathname.startsWith("/auth/") && url.pathname !== "/__prometheus_clear") {
      try {
        const tu = new URL(url.searchParams.get("url") || "");
        if (tu.protocol === "http:" || tu.protocol === "https:") {
          return Response.redirect(url.origin + proxiedPath(tu), 302);
        }
      } catch (e) { /* fall through to legacy handling */ }
    }

    if (url.pathname.startsWith("/auth/")) {
      const authRes = await handleAuthRoutes(request, url, env);
      if (authRes) return authRes;
    }

    if (url.pathname === "/__prometheus_clear") {
      const clearHtml = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Clear Storage</title></head><body><script>(async function(){
        try { localStorage.clear(); } catch (e) {}
        try { sessionStorage.clear(); } catch (e) {}
        try {
          if (window.caches && caches.keys) {
            var ks = await caches.keys();
            await Promise.all(ks.map(function(k){ return caches.delete(k); }));
          }
        } catch (e) {}
        try {
          if (window.indexedDB && indexedDB.databases) {
            var dbs = await indexedDB.databases();
            await Promise.all(dbs.map(function(d){ return d && d.name ? new Promise(function(res){ var r = indexedDB.deleteDatabase(d.name); r.onsuccess = r.onerror = r.onblocked = res; }) : Promise.resolve(); }));
          }
        } catch (e) {}
        try {
          document.cookie.split(";").forEach(function(c){
            var eq = c.indexOf("=");
            var name = (eq > -1 ? c.slice(0, eq) : c).trim();
            if (name) document.cookie = name + "=;expires=Thu, 01 Jan 1970 00:00:00 GMT;path=/;SameSite=None;Secure";
          });
        } catch (e) {}
        try { parent.postMessage({ prometheus: "cleared" }, "*"); } catch (e) {}
      })();</script></body></html>`;
      return new Response(clearHtml, {
        status: 200,
        headers: {
          "content-type": "text/html; charset=utf-8",
          "Clear-Site-Data": '"cache", "cookies", "storage"',
          "Cache-Control": "no-store",
          "Access-Control-Allow-Origin": "*",
        },
      });
    }

    const ytq = url.searchParams.get("ytq");
    if (ytq && ytq.trim()) {
      const selfYt = url.origin + url.pathname;
      return Response.redirect(px(selfYt, "https://www.youtube.com/results?search_query=" + ytq.trim()), 302);
    }
    const qq = url.searchParams.get("q");
    if (qq) {
      const page = Math.min(99, Math.max(1, parseInt(url.searchParams.get("p") || "1", 10) || 1));
      const cacheKey = new Request(url.origin + url.pathname + "?q=" + encodeURIComponent(qq) + "&p=" + page + "&v=3");
      if (looksLikeUrl(qq)) {
        const selfBase0 = url.origin + url.pathname;
        return Response.redirect(px(selfBase0, asUrl(qq)), 302);
      }
      try {
        const hit = await caches.default.match(cacheKey);
        if (hit) return hit;
      } catch (e) {}
      try {
        if (env && env.BRAVE_KEY) {
          const bres = page <= 2 ? await braveSearch(qq, url, env, page) : null;
          if (bres && bres.items.length) return renderWebResults(bres.items.slice(0, 9), qq, url, "Brave", page, true, 99, false, ((page - 1) * 9) + 1);
        }
      } catch (e) { /* fall through to Marginalia */ }
      try {
        const mres = await marginaliaSearch(qq, url, page);
        if (mres && mres.items.length) {
          const mStart = (env && env.BRAVE_KEY && page > 2) ? (19 + ((page - 3) * 12)) : (((page - 1) * 12) + 1);
          const rendered = renderWebResults(mres.items.slice(0, 12), qq, url, "Marginalia", page, true, 99, false, mStart);
          if (rendered) return rendered;
        }
      } catch (e) { /* fall through to DDG */ }
      // Page 2+ can't use DDG (no paging there): if the paged backends came
      // up empty, say so honestly instead of looping page 1 or walling.
      if (page > 1) {
        const end = renderWebResults([], qq, url, "web", page, false, 99, true);
        if (end) return end;
      }
      // Server-side search: POST the query to DDG and return rewritten HTML
      // directly. GETs to /html/ 522 from Workers egress far more often than POSTs.
      const selfBase0 = url.origin + url.pathname;
      const toProxy0 = (abs) => px(selfBase0, abs);
      try {
        const ddgRes = await fetch("https://html.duckduckgo.com/html/", {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
            "Referer": "https://html.duckduckgo.com/",
            "User-Agent": request.headers.get("User-Agent") || "Mozilla/5.0 PrometheusProxy/1.0",
          },
          body: "q=" + encodeURIComponent(qq),
          redirect: "manual",
        });
        const bloc = ddgRes.headers.get("location");
        if (bloc && ddgRes.status >= 300 && ddgRes.status < 400) {
          let abs;
          try { abs = new URL(bloc, "https://html.duckduckgo.com").toString(); } catch { abs = bloc; }
          return Response.redirect(toProxy0(abs), ddgRes.status);
        }
        const ctype0 = (ddgRes.headers.get("content-type") || "").toLowerCase();
        if (ctype0.includes("text/html")) {
          const html0 = await ddgRes.text();
          if (isDDGChallenge(html0)) {
            return challengeResponse(qq,
              selfBase0 + "?q=" + encodeURIComponent(qq),
              "https://html.duckduckgo.com/html/?q=" + encodeURIComponent(qq),
              selfBase0);
          }
          if (ddgRes.status === 200) {
            return new Response(rewriteSearchHtml(html0, "https://html.duckduckgo.com/html/", url), {
              status: 200,
              headers: { "content-type": "text/html; charset=utf-8", "Access-Control-Allow-Origin": "*" },
            });
          }
        } else if (ddgRes.ok) {
          return new Response(ddgRes.body, { status: ddgRes.status, headers: { "Access-Control-Allow-Origin": "*" } });
        }
      } catch (e) { /* fall through to GET redirect */ }
      const ddg = "https://html.duckduckgo.com/html/?q=" + encodeURIComponent(qq);
      return Response.redirect(px(selfBase0, ddg), 302);
    }
    if (url.pathname === "/" && !url.searchParams.has("url")) {
      const selfHome = url.origin + url.pathname;
      const home = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">`
        + `<meta name="viewport" content="width=device-width,initial-scale=1">`
        + `<title>Prometheus</title>`
        + `<style>body{background:#0a0f0a;color:#c9e6c9;font-family:system-ui,sans-serif;margin:0;min-height:100vh;display:flex;flex-direction:column}`
        + chromeCss() + heroCss()
        + `.wrap{max-width:640px;margin:0 auto;width:100%;padding:24px;box-sizing:border-box;flex:1;display:flex;flex-direction:column}`
        + `.herowrap{margin:auto 0}`
        + `</style></head>`
        + `<body><div class="wrap"><div class="herowrap" id="herowrap">${heroHtml(selfHome, "", false)}</div>`
        + `<script>try{parent.postMessage({prometheus:"nav",home:true},"*")}catch(e){}</script>`
        + `<script>(function(){var f=document.querySelector(".hero form");if(!f)return;f.addEventListener("submit",function(ev){ev.preventDefault();var hero=f.closest(".hero");if(hero)hero.classList.add("leaving");var q=f.q.value;setTimeout(function(){location.href=location.origin+location.pathname+"?q="+encodeURIComponent(q)},640);});})();</script>`
        + `</div></body></html>`;
      return new Response(home, { status: 200, headers: { "content-type": "text/html; charset=utf-8", "Access-Control-Allow-Origin": "*" } });
    }

    // Same-origin fallback: relative navigations, subresources, and API calls
    // from an already-proxied page (e.g. YouTube's /results, /watch,
    // /youtubei/*, /s/*) carry no target of their own.
    if (!url.searchParams.has("url") && !url.searchParams.has("q") && !url.searchParams.has("ytq") && url.pathname !== "/" && !targetFromPath(url)) {
      // First-class YouTube page routes: redirect directly into clean proxy
      // paths so searching or clicking inside YouTube works even when
      // browsers block third-party cookies or strip Referer.
      if (
        url.pathname === "/results"
        || url.pathname === "/watch" || url.pathname === "/watch/"
        || url.pathname === "/playlist"
        || url.pathname.startsWith("/shorts/")
        || url.pathname.startsWith("/live/")
        || url.pathname.startsWith("/feed/")
        || url.pathname.startsWith("/channel/")
        || url.pathname.startsWith("/c/")
        || url.pathname.startsWith("/user/")
        || url.pathname.startsWith("/@")
      ) {
        const ytDest = "https://www.youtube.com" + url.pathname + url.search;
        return Response.redirect(url.origin + proxiedPath(ytDest), 302);
      }

      const ref = request.headers.get("Referer") || "";
      let refTarget = null;
      let refBase = url.origin + "/";
      try {
        const refUrl = new URL(ref);
        refBase = refUrl.origin + refUrl.pathname;
        const rt = refUrl.searchParams.get("url");
        if (rt) refTarget = new URL(rt);
        else {
          const rtp = targetFromPath(refUrl);
          if (rtp) refTarget = new URL(rtp);
        }
      } catch (e) {}
      if (!refTarget) {
        const cookieHdr = request.headers.get("Cookie") || "";
        const cm = cookieHdr.match(/(?:^|;\s*)prometheus_origin=([^;]+)/);
        if (cm) {
          try {
            const co = new URL(decodeURIComponent(cm[1]));
            if (co.protocol === "http:" || co.protocol === "https:") refTarget = co;
          } catch (e) {}
        }
      }
      if (!refTarget && (
        url.pathname.startsWith("/youtubei/")
        || url.pathname.startsWith("/s/")
        || url.pathname.startsWith("/yts/")
        || url.pathname.startsWith("/api/")
      )) {
        refTarget = new URL("https://www.youtube.com/");
      }
      if (!refTarget) {
        return new Response("Not found. Open pages as /example.com/path.", { status: 404 });
      }
      let sub;
      try {
        sub = new URL(url.pathname + url.search, refTarget);
      } catch (e) {
        return new Response("Bad path.", { status: 400 });
      }
      if (sub.origin !== refTarget.origin) {
        return new Response("Cross-origin subresources are not proxied.", { status: 403 });
      }
      const fwd = new Headers();
      for (const [k, v] of request.headers) {
        const lk = k.toLowerCase();
        if (HOP_HEADERS.has(lk) || STRIP_REQ.has(lk)) continue;
        if (lk === "cookie") continue;
        try { fwd.set(k, v); } catch (e) {}
      }
      let subCookie = "";
      try {
        const ctype = (request.headers.get("Content-Type") || "").toLowerCase();
        const isLoginPost = request.method === "POST" && (sub.pathname.indexOf("/AccountsSignInUi/data") === 0 || sub.pathname.indexOf("/signin/challenge") === 0);
        if (!isLoginPost) subCookie = buildUpstreamCookieHeader(request, sub.hostname);
      } catch (eCk) { subCookie = ""; }
      if (subCookie) {
        fwd.set("Cookie", subCookie);
      } else {
        try {
          var refHost2 = "";
          try { refHost2 = new URL(ref).hostname.toLowerCase(); } catch (e3) {}
          var sh2 = (sub.hostname || "").toLowerCase();
          var sameFlow2 = (sh2 === "accounts.google.com" || sh2.endsWith(".accounts.google.com"))
            && (refHost2 === "accounts.google.com" || refHost2.endsWith(".accounts.google.com")
              || refHost2 === "mail.google.com" || refHost2.endsWith(".mail.google.com"));
          if (sameFlow2) {
            const gCookie2 = buildUpstreamCookieHeader(request, "accounts.google.com");
            if (gCookie2) fwd.set("Cookie", gCookie2);
          }
        } catch (e3) {}
      }
      fwd.set("Referer", refTarget.toString());
      if (!["GET", "HEAD"].includes(request.method) || isYouTubeHost(sub.hostname)) {
        fwd.set("Origin", sub.origin);
      }
      try {
        var refHost = "";
        try { refHost = new URL(ref).hostname.toLowerCase(); } catch (e2) {}
        var sh = sub.hostname.toLowerCase();
        var sameGoogleLoginFlow = (sh === "accounts.google.com" || sh.endsWith(".accounts.google.com"))
          && (refHost === "accounts.google.com" || refHost.endsWith(".accounts.google.com")
            || refHost === "mail.google.com" || refHost.endsWith(".mail.google.com"));
        if (sameGoogleLoginFlow) {
          try {
            const g2 = buildUpstreamCookieHeader(request, "accounts.google.com");
            if (g2) fwd.set("Cookie", g2);
          } catch (eFill) {}
        }
      } catch (e2) {}
      let subUp;
      try {
        subUp = await fetch(sub.toString(), {
          method: request.method,
          headers: fwd,
          body: ["GET", "HEAD"].includes(request.method) ? undefined : request.body,
          redirect: "manual",
        });
      } catch (e) {
        return new Response("Upstream fetch failed.", { status: 502 });
      }
      const sloc = subUp.headers.get("location");
      if (sloc && subUp.status >= 300 && subUp.status < 400) {
        let abs;
        try { abs = resolveRedirectLocation(sloc, sub).toString(); } catch { abs = sloc; }
        const out = new Headers();
        out.set("location", proxiedPath(abs));
        appendProxiedSetCookies(subUp.headers, out, sub.hostname);
        return new Response(null, { status: subUp.status, headers: out });
      }
      const outH = new Headers();
      for (const [k, v] of subUp.headers) {
        const lk = k.toLowerCase();
        if (HOP_HEADERS.has(lk) || STRIP_RES.has(lk)) continue;
        if (lk === "set-cookie" || lk === "content-length") continue;
        try { outH.append(k, v); } catch (e) {}
      }
      appendProxiedSetCookies(subUp.headers, outH, sub.hostname);
      outH.set("Access-Control-Allow-Origin", "*");
      return new Response(subUp.body, { status: subUp.status, headers: outH });
    }

    const targetRaw = url.searchParams.get("url") || targetFromPath(url) || "";
    let target;
    try {
      target = new URL(targetRaw);
    } catch {
      return new Response("Bad ?url parameter.", { status: 400 });
    }
    if (target.protocol !== "http:" && target.protocol !== "https:") {
      return new Response("Only http(s) targets allowed.", { status: 400 });
    }

    // Resolve signed-in Prometheus Google OAuth / identity context for YouTube pages.
    let ytAuthCtx = null;
    if (isYouTubeHost(target.hostname) && request.method === "GET") {
      const { session, refreshedCookie } = await getActiveOAuthSession(request, env);
      const identitySess = session ? null : await getIdentitySession(request, env);
      ytAuthCtx = {
        hasApi: !!session,
        session,
        refreshedCookie,
        profile: (session && session.profile) || (identitySess && identitySess.profile) || null,
      };
      const yh0 = target.hostname.toLowerCase();
      const yp0 = target.pathname;
      const isMainYt = yh0 === "youtube.com" || yh0 === "www.youtube.com" || yh0 === "m.youtube.com";
      if (isMainYt) {
        const feedView = (yp0 === "/" || yp0 === "") ? "home"
          : (yp0 === "/feed/subscriptions" ? "subs"
          : (yp0 === "/feed/you" || yp0 === "/feed/library" ? "you"
          : (yp0 === "/feed/playlists" ? "playlists" : "")));
        if (feedView && ytAuthCtx.hasApi) {
          const feedData = await fetchSignedInYouTubeFeed(ytAuthCtx.session, feedView);
          return youTubeHomePage(url, ytAuthCtx, feedData, feedView);
        }
        if ((feedView === "subs" || feedView === "you" || feedView === "playlists") && ytAuthCtx.profile) {
          return youTubeHomePage(url, ytAuthCtx, null, feedView);
        }
      }
    }

    const headers = new Headers();
    for (const [k, v] of request.headers) {
      const lk = k.toLowerCase();
      if (HOP_HEADERS.has(lk) || STRIP_REQ.has(lk) || lk === "cookie") continue;
      try { headers.set(k, v); } catch { /* skip bad headers */ }
    }
    headers.set("Referer", target.origin + "/");
    if (!["GET", "HEAD"].includes(request.method) || isYouTubeHost(target.hostname)) {
      headers.set("Origin", target.origin);
    }
    let upCookie = "";
    try {
      const rc = request.headers.get("Cookie") || "";
      const ctypeM = (request.headers.get("Content-Type") || "").toLowerCase();
      const isLoginPostM = request.method === "POST" && (target.pathname.indexOf("/AccountsSignInUi/data") === 0 || target.pathname.indexOf("/signin/challenge") === 0);
      if (/(?:^|;\s*)prometheus_identity=/.test(rc)) {
        upCookie = buildUpstreamCookieHeader(request, target.hostname);
      } else if (!isLoginPostM) {
        upCookie = buildUpstreamCookieHeader(request, target.hostname);
        if (!upCookie) {
          const inCookies = parseCookies(rc);
          const direct = [];
          for (const [k, v] of inCookies) {
            if (k === "prometheus_origin" || k === "prometheus_session" || k === "prometheus_identity" || k === "prometheus_oauth_state" || k.startsWith("pck_")) continue;
            if (/^[A-Za-z0-9_.-]+$/.test(k)) direct.push(k + "=" + v);
          }
          if (direct.length) upCookie = direct.join("; ");
        }
      }
    } catch (eC) { upCookie = buildUpstreamCookieHeader(request, target.hostname); }
    if (upCookie) {
      headers.set("Cookie", upCookie);
    }
    if (!headers.has("Accept-Language")) {
      headers.set("Accept-Language", "en-US,en;q=0.9");
    }
    headers.set("User-Agent", request.headers.get("User-Agent") || "Mozilla/5.0 PrometheusProxy/1.0");

    let upstream;
    let upstreamNote = "";
    try {
      upstream = await fetch(target.toString(), {
        method: request.method,
        headers,
        body: ["GET", "HEAD"].includes(request.method) ? undefined : request.body,
        redirect: "manual",
      });
      if (upstream.status === 401 && /(^|\.)accounts\.google\.com$/i.test(target.hostname)) {
        upstreamNote = "Google rejected the proxied sign-in call without the browser session cookies.";
      }
    } catch (e) {
      return new Response("Upstream fetch failed: " + (e && e.message ? e.message : e), { status: 502 });
    }

    if (upstream.status === 401 && /(^|\.)accounts\.google\.com$/i.test(target.hostname)) {
      return new Response("Google rejected the proxied sign-in call (401) without the browser session cookies. Sign in via the Prometheus drawer\u2019s Google sign-in instead of the embedded form.", {
        status: 200,
        headers: { "content-type": "text/plain; charset=utf-8", "Access-Control-Allow-Origin": "*" },
      });
    }
    // Rewrite redirects to stay inside the proxy while preserving session cookies.
    const loc = upstream.headers.get("location");
    if (loc && upstream.status >= 300 && upstream.status < 400) {
      let abs;
      try { abs = resolveRedirectLocation(loc, target).toString(); } catch { abs = loc; }
      try {
        const absUrl = new URL(abs);
        const ah = absUrl.hostname.toLowerCase();
        const walled = (ah === "www.google.com" || ah === "google.com" || ah.endsWith(".google.com")) && (absUrl.pathname.indexOf("/sorry") === 0 || absUrl.pathname.indexOf("consent") >= 0);
        const consentYt = ah === "consent.youtube.com" || ah.endsWith(".consent.youtube.com");
        if ((walled || consentYt) && isYouTubeHost(target.hostname)) {
          const wall = await youTubeWallPage(target, url);
          if (wall) return wall;
        }
      } catch (e) {}
      const selfBase = url.origin + url.pathname;
      const out = new Headers();
      out.set("location", proxiedPath(abs));
      appendProxiedSetCookies(upstream.headers, out, target.hostname);
      return new Response(null, { status: upstream.status, headers: out });
    }

    const outHeaders = new Headers();
    for (const [k, v] of upstream.headers) {
      const lk = k.toLowerCase();
      if (HOP_HEADERS.has(lk) || STRIP_RES.has(lk)) continue;
      if (lk === "set-cookie") continue;
      try { outHeaders.append(k, v); } catch { /* skip */ }
    }
    appendProxiedSetCookies(upstream.headers, outHeaders, target.hostname);
    const ctype = (upstream.headers.get("content-type") || "").toLowerCase();
    if (ctype.includes("text/html")) {
      let bodyText = await upstream.text();
      if (isYouTubeHost(target.hostname) && isYouTubeWallBody(bodyText)) {
        const wall = await youTubeWallPage(target, url);
        if (wall) return wall;
      }
      if (isYouTubeHost(target.hostname)) {
        const yh = target.hostname.toLowerCase();
        const yp = target.pathname;
        const isYtHome = (yh === "youtube.com" || yh === "www.youtube.com" || yh === "m.youtube.com") && (yp === "/" || yp === "");
        const yq = (yh === "youtube.com" || yh === "www.youtube.com" || yh === "m.youtube.com") && yp === "/results" ? (target.searchParams.get("search_query") || "") : "";
        if (isYtHome && !hasYtVideos(bodyText)) {
          return youTubeHomePage(url, ytAuthCtx, null, "home");
        }
        if (yq) {
          const sp = target.searchParams.get("sp") || "";
          const videoOnly = sp === "" || sp.indexOf("EgIQAQ") === 0;
          const em = bodyText.match(/"estimatedResults":"(\d+)"/);
          const est = em ? em[1] : "";
          if (videoOnly) {
            const uitems = extractYtSearchItems(bodyText);
            if (uitems.length) return youTubeGridPage(uitems, yq, url, est, "YouTube", ytAuthCtx);
          }
          if (env && env.BRAVE_KEY) {
            const vitems = await braveVideos(yq, env, 20);
            if (vitems.length) return youTubeGridPage(vitems.slice(0, 20).map((v) => Object.assign({ avatar: "", published: "", verified: false, live: false }, v)), yq, url, "", "Brave", ytAuthCtx);
          }
        }
      }
      if (target.hostname.includes("duckduckgo") && isDDGChallenge(bodyText)) {
        return challengeResponse(null, url.href, target.toString(), url.origin + url.pathname);
      }
      if (isYouTubeHost(target.hostname)) {
        bodyText = rewriteYouTubeHtml(bodyText, target, url);
      } else {
        const selfBase = url.origin + url.pathname;
        const toProxy = (abs) => px(selfBase, abs);
        const dec = (enc) => decodeURIComponent(String(enc).replace(/\+/g, " "));
        bodyText = bodyText.replace(/href="\/\/duckduckgo\.com\/html\/\?uddg=([^"&]+)"/g, (m, enc) => { try { return `href="${toProxy(dec(enc))}"`; } catch (e) { return m; } });
        bodyText = bodyText.replace(/href="\/html\/\?uddg=([^"&]+)"/g, (m, enc) => { try { return `href="${toProxy(dec(enc))}"`; } catch (e) { return m; } });
        bodyText = bodyText.replace(/href="(\/(html|lite)\/[^"]*)"/g, (m, p1) => { try { return `href="${toProxy(new URL(p1, target).toString())}"`; } catch (e) { return m; } });
        const navPing = `<script>try{parent.postMessage({prometheus:"nav",home:false,url:${safeJsonForScript(target.toString())}},"*")}catch(e){}</script>`;
        bodyText = /<\/body>/i.test(bodyText) ? bodyText.replace(/<\/body>/i, () => navPing + "</body>") : bodyText + navPing;
      }
      const rwHeaders = new Headers();
      for (const kv of outHeaders) {
        if (kv[0].toLowerCase() === "content-length") continue;
        try { rwHeaders.append(kv[0], kv[1]); } catch (e) {}
      }
      rwHeaders.set("Access-Control-Allow-Origin", "*");
      rwHeaders.append("Set-Cookie", "prometheus_origin=" + encodeURIComponent(target.origin) + "; Path=/; SameSite=None; Secure");
      if (upstreamNote) {
        const note = `<div style="background:#221014;border:1px solid #7f2d2d;color:#e0a0a0;border-radius:8px;padding:10px 14px;font-size:13px;margin:12px 0">Google sign-in needs its own session here (${escHtml(upstreamNote)}). If this page asks you to sign in again, use the Prometheus drawer&apos;s Google sign-in instead of the embedded form.</div>`;
        if (/<body[^>]*>/i.test(bodyText)) bodyText = bodyText.replace(/<body[^>]*>/i, (m) => m + note);
        else bodyText = note + bodyText;
        const rwHeaders2 = new Headers();
        for (const kv of rwHeaders) {
          if (kv[0].toLowerCase() === "content-length") continue;
          try { rwHeaders2.append(kv[0], kv[1]); } catch (e) {}
        }
        rwHeaders2.set("Access-Control-Allow-Origin", "*");
        return new Response(bodyText, { status: 200, headers: rwHeaders2 });
      }
      return new Response(bodyText, { status: upstream.status, headers: rwHeaders });
    }
    // No framing restrictions of our own; allow the Pages frontend to frame us.
    outHeaders.set("Access-Control-Allow-Origin", "*");

    return new Response(upstream.body, { status: upstream.status, headers: outHeaders });
  },
};
