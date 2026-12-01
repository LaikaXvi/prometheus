// Prometheus proxy — Cloudflare Worker backend.
//
// Deploy:
//   1. npm i -g wrangler && wrangler login
//   2. wrangler init --yes  (or paste this file as src/index.js)
//   3. wrangler deploy
//   4. Copy the workers.dev URL into config.js as WORKER_URL on the Pages site.
//
// Security: lock ALLOWED_HOSTS to the domains you actually need.
// Everything else gets a 403. No open relay.

const ALLOWED_HOSTS = new Set([
  "www.youtube.com",
  "youtube.com",
  "m.youtube.com",
  "youtu.be",
  "www.youtube-nocookie.com",
  "i.ytimg.com",
  "yt3.ggpht.com",
  "googlevideo.com",
  "duckduckgo.com",
  "html.duckduckgo.com",
]);

function hostAllowed(hostname) {
  const h = hostname.toLowerCase();
  if (ALLOWED_HOSTS.has(h)) return true;
  for (const base of ALLOWED_HOSTS) {
    if (h.endsWith("." + base)) return true;
  }
  return false;
}

const HOP_HEADERS = new Set([
  "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
  "te", "trailers", "transfer-encoding", "upgrade",
]);
const STRIP_REQ = new Set(["host", "origin", "referer", "cf-connecting-ip", "x-forwarded-for", "x-forwarded-proto", "cf-ray", "cf-visitor"]);
const STRIP_RES = new Set(["content-security-policy", "content-security-policy-report-only", "x-frame-options", "report-to", "nel"]);

// A DDG bot-check ("anomaly" captcha) can never complete through the proxy:
// its images/cookies/tokens belong to the Worker's egress session, so serve
// our own interstitial instead of a broken captcha.
// Marginalia (old text UI) answers plain GETs with no captcha — only a ~2s
// politeness wait redeemed via an sst token. Server-side flow: wait page ->
// sleep -> redeem -> parse result cards -> render our own results page so
// everything stays inside the proxy.
const MARGINALIA_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";
async function marginaliaSearch(qq, url) {
  const M = "https://old-search.marginalia.nu";
  const qe = encodeURIComponent(qq);
  const h = { "User-Agent": MARGINALIA_UA, "Accept": "text/html", "Accept-Language": "en-US,en;q=0.9" };
  const r1 = await fetch(M + "/search?query=" + qe, { headers: h });
  if (!r1.ok) return null;
  const w = await r1.text();
  if (!w.includes("sst=") && w.includes("search-result")) return renderMarginaliaResults(w, qq, url);
  const m = w.match(/sst=(S-[\w-]+)/);
  if (!m) return null;
  await new Promise((res) => setTimeout(res, 2200));
  const r2 = await fetch(M + "/search?query=" + qe + "&sst=" + m[1], {
    headers: { ...h, "Referer": M + "/search?query=" + qe },
  });
  if (!r2.ok) return null;
  const html = await r2.text();
  if (!html.includes("search-result")) return null;
  return renderMarginaliaResults(html, qq, url);
}
function renderMarginaliaResults(html, qq, url) {
  const strip = (x) => x.replace(/<[^>]+>/g, "").replace(/\s+/g, " ").trim();
  const items = [];
  const blocks = [...html.matchAll(/<section[^>]*class="card search-result"[^>]*>([\s\S]*?)<\/section>/g)];
  for (const b of blocks.slice(0, 12)) {
    const u = b[1].match(/<a[^>]+class="title"[^>]+href="([^"]+)"/);
    if (!u || !/^https?:\/\//.test(u[1])) continue;
    const t = b[1].match(/<a[^>]+class="title"[^>]*>([\s\S]*?)<\/a>/);
    const d = b[1].match(/<p class="description">([\s\S]*?)<\/p>/);
    items.push({ url: u[1], title: t ? strip(t[1]).slice(0, 150) || u[1] : u[1], desc: d ? strip(d[1]).slice(0, 300) : "" });
    if (items.length >= 12) break;
  }
  if (!items.length) return null;
  const selfBase = url.origin + url.pathname;
  const cards = items.map((it, i) =>
    `<div class="r"><div class="n">${i + 1}</div><div><a class="t" href="${escHtml(it.url)}" target="_blank" rel="noopener">${escHtml(it.title)}</a>`
    + `<div class="u">${escHtml(it.url.length > 80 ? it.url.slice(0, 80) + "\u2026" : it.url)}</div>`
    + (it.desc ? `<div class="d">${escHtml(it.desc)}</div>` : "") + `</div></div>`).join("");
  const page = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">`
    + `<meta name="viewport" content="width=device-width,initial-scale=1">`
    + `<title>${escHtml(qq)} - Prometheus Search</title>`
    + `<style>body{background:#0a0f0a;color:#c9e6c9;font-family:system-ui,sans-serif;margin:0;padding:24px}`
    + `.wrap{max-width:720px;margin:0 auto}h1{color:#4ade80;font-size:20px}`
    + `form{display:flex;gap:8px;margin:16px 0 24px}input{flex:1;padding:10px 14px;border-radius:8px;border:1px solid #1f5c2e;background:#0e160e;color:#e6f5e6;font-size:15px}`
    + `button{padding:10px 20px;border-radius:8px;border:0;background:#16a34a;color:#fff;font-weight:700;cursor:pointer}`
    + `.r{display:flex;gap:12px;margin-bottom:20px}.n{color:#2f7a3f;font-weight:700}`
    + `a.t{color:#7dd3a8;font-size:16px;font-weight:600;text-decoration:none}a.t:hover{text-decoration:underline}`
    + `.u{color:#4ade80;font-size:12px;margin:2px 0;word-break:break-all}.d{font-size:13px;line-height:1.5;color:#a9cfa9}`
    + `.src{margin-top:28px;font-size:12px;color:#2f7a3f}</style></head>`
    + `<body><div class="wrap"><h1>Prometheus Search</h1>`
    + `<form action="${escHtml(selfBase)}" method="get"><input name="q" value="${escHtml(qq)}"><button type="submit">Go</button></form>`
    + cards
    + `<div class="src">Results via Marginalia, rendered inside the proxy. Result links open directly.</div>`
    + `</div></body></html>`;
  const res = new Response(page, { status: 200, headers: { "content-type": "text/html; charset=utf-8", "Access-Control-Allow-Origin": "*" } });
  try {
    const cache = caches.default;
    cache.put(new Request(selfBase + "?q=" + encodeURIComponent(qq)), res.clone()).catch(() => {});
  } catch (e) {}
  return res;
}
// YouTube watch pages can't be proxied raw: the player shell loads but its
// /youtubei/* calls resolve against us and googlevideo stream URLs are
// IP-locked to whoever fetched them. Instead render our own watch page with
// the privacy-enhanced embed, which plays from the viewer's own IP.
function youTubeVideoId(target) {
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
  return null;
}
async function youTubeWatchPage(target, url, vid) {
  let title = "YouTube video " + vid, author = "";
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
  const thumb = "https://i.ytimg.com/vi/" + vid + "/hqdefault.jpg";
  const page = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">`
    + `<meta name="viewport" content="width=device-width,initial-scale=1">`
    + `<meta property="og:image" content="${thumb}">`
    + `<title>${escHtml(title)} - Prometheus</title>`
    + `<style>body{background:#0a0f0a;color:#c9e6c9;font-family:system-ui,sans-serif;margin:0;padding:24px}`
    + `.wrap{max-width:860px;margin:0 auto}h1{color:#e6f5e6;font-size:18px;margin:0 0 4px}`
    + `.by{color:#4ade80;font-size:13px;margin-bottom:16px}`
    + `.player{position:relative;padding-top:56.25%;border-radius:12px;overflow:hidden;border:1px solid #1f5c2e;background:#000}`
    + `.player iframe{position:absolute;top:0;left:0;width:100%;height:100%;border:0}`
    + `.row{display:flex;gap:12px;margin-top:16px;flex-wrap:wrap}`
    + `a.btn{padding:10px 18px;border-radius:8px;text-decoration:none;font-weight:600;font-size:14px}`
    + `a.out{border:1px solid #1f5c2e;color:#4ade80}</style></head>`
    + `<body><div class="wrap"><h1>${escHtml(title)}</h1>`
    + (author ? `<div class="by">${escHtml(author)}</div>` : "")
    + `<div class="player"><iframe src="https://www.youtube-nocookie.com/embed/${vid}" allowfullscreen allow="accelerometer; autoplay; clipboard-write; encrypted-media; gyroscope; picture-in-picture"></iframe></div>`
    + `<div class="row"><a class="btn out" href="${escHtml(target.toString())}" target="_blank" rel="noopener">Open on YouTube</a></div>`
    + `</div></body></html>`;
  return new Response(page, { status: 200, headers: { "content-type": "text/html; charset=utf-8", "Access-Control-Allow-Origin": "*" } });
}
function escHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
}
function isDDGChallenge(html) {
  return html.includes("anomaly-modal") || html.includes("anomaly.js");
}
function challengeResponse(query, tryHref, directHref) {
  const q = query ? `<p>Query: <code>${escHtml(query)}</code></p>` : "";
  const page = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">`
    + `<meta name="viewport" content="width=device-width,initial-scale=1">`
    + `<title>Search flagged as automated</title>`
    + `<style>body{background:#0a0f0a;color:#c9e6c9;font-family:system-ui,sans-serif;display:flex;min-height:100vh;margin:0;align-items:center;justify-content:center}`
    + `.card{max-width:560px;padding:32px;border:1px solid #1f5c2e;border-radius:12px;background:#0e160e}`
    + `h1{color:#4ade80;font-size:20px;margin:0 0 12px}p{line-height:1.5;font-size:14px}`
    + `code{background:#1a2b1a;padding:2px 6px;border-radius:4px;word-break:break-all}`
    + `.row{display:flex;gap:12px;margin-top:20px;flex-wrap:wrap}`
    + `a.btn{padding:10px 18px;border-radius:8px;text-decoration:none;font-weight:600;font-size:14px}`
    + `a.go{background:#16a34a;color:#fff}a.out{border:1px solid #1f5c2e;color:#4ade80}</style></head>`
    + `<body><div class="card"><h1>DuckDuckGo flagged this search as automated</h1>`
    + `${q}<p>DuckDuckGo bot-checks traffic from shared proxy servers, and its picture challenge `
    + `can&apos;t complete through one (the images and check-tokens belong to the proxy&apos;s session, not your browser). `
    + `Your query is intact &mdash; retry it, or run it directly on DuckDuckGo:</p>`
    + `<div class="row"><a class="btn go" href="${escHtml(tryHref)}">Try the search again</a>`
    + `<a class="btn out" href="${escHtml(directHref)}" target="_blank" rel="noopener">Open on DuckDuckGo directly</a></div>`
    + `</div></body></html>`;
  return new Response(page, { status: 200, headers: { "content-type": "text/html; charset=utf-8", "Access-Control-Allow-Origin": "*" } });
}
// Rewrite DDG search HTML so result links stay inside the proxy.
function rewriteSearchHtml(bodyText, targetBase, url) {
  const selfBase = url.origin + url.pathname;
  const toProxy = (abs) => selfBase + "?url=" + encodeURIComponent(abs);
  const dec = (enc) => decodeURIComponent(String(enc).replace(/\+/g, " "));
  const target = new URL(targetBase);
  bodyText = bodyText.replace(/href="\/\/duckduckgo\.com\/html\/\?uddg=([^"&]+)"/g, (m, enc) => { try { return `href="${toProxy(dec(enc))}"`; } catch (e) { return m; } });
  bodyText = bodyText.replace(/href="\/html\/\?uddg=([^"&]+)"/g, (m, enc) => { try { return `href="${toProxy(dec(enc))}"`; } catch (e) { return m; } });
  bodyText = bodyText.replace(/href="(\/(html|lite)\/[^"]*)"/g, (m, p1) => { try { return `href="${toProxy(new URL(p1, target).toString())}"`; } catch (e) { return m; } });
  return bodyText;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    const qq = url.searchParams.get("q");
    if (qq) {
      try {
        const hit = await caches.default.match(new Request(url.origin + url.pathname + "?q=" + encodeURIComponent(qq)));
        if (hit) return hit;
      } catch (e) {}
      try {
        const mres = await marginaliaSearch(qq, url);
        if (mres) return mres;
      } catch (e) { /* fall through to DDG */ }
      // Server-side search: POST the query to DDG and return rewritten HTML
      // directly. GETs to /html/ 522 from Workers egress far more often than POSTs.
      const selfBase0 = url.origin + url.pathname;
      const toProxy0 = (abs) => selfBase0 + "?url=" + encodeURIComponent(abs);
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
              "https://html.duckduckgo.com/html/?q=" + encodeURIComponent(qq));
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
      return Response.redirect(selfBase0 + "?url=" + encodeURIComponent(ddg), 302);
    }
    if (url.pathname === "/" && !url.searchParams.has("url")) {
      return new Response("Prometheus proxy alive. Use ?url=<encoded-target>.", {
        headers: { "content-type": "text/plain" },
      });
    }

    const targetRaw = url.searchParams.get("url") || "";
    let target;
    try {
      target = new URL(targetRaw);
    } catch {
      return new Response("Bad ?url parameter.", { status: 400 });
    }
    if (target.protocol !== "http:" && target.protocol !== "https:") {
      return new Response("Only http(s) targets allowed.", { status: 400 });
    }
    if (!hostAllowed(target.hostname)) {
      return new Response("Host not allowlisted: " + target.hostname, { status: 403 });
    }

    const ytVid = youTubeVideoId(target);
    if (ytVid) return youTubeWatchPage(target, url, ytVid);

    const headers = new Headers();
    for (const [k, v] of request.headers) {
      const lk = k.toLowerCase();
      if (HOP_HEADERS.has(lk) || STRIP_REQ.has(lk)) continue;
      try { headers.set(k, v); } catch { /* skip bad headers */ }
    }
    headers.set("Referer", target.origin + "/");
    headers.set("User-Agent", request.headers.get("User-Agent") || "Mozilla/5.0 PrometheusProxy/1.0");

    let upstream;
    try {
      upstream = await fetch(target.toString(), {
        method: request.method,
        headers,
        body: ["GET", "HEAD"].includes(request.method) ? undefined : request.body,
        redirect: "manual",
      });
    } catch (e) {
      return new Response("Upstream fetch failed: " + (e && e.message ? e.message : e), { status: 502 });
    }

    // Rewrite redirects to stay inside the proxy.
    const loc = upstream.headers.get("location");
    if (loc && upstream.status >= 300 && upstream.status < 400) {
      let abs;
      try { abs = new URL(loc, target).toString(); } catch { abs = loc; }
      const selfBase = url.origin + url.pathname;
      const out = new Headers();
      out.set("location", selfBase + "?url=" + encodeURIComponent(abs));
      return new Response(null, { status: upstream.status, headers: out });
    }

    const outHeaders = new Headers();
    for (const [k, v] of upstream.headers) {
      const lk = k.toLowerCase();
      if (HOP_HEADERS.has(lk) || STRIP_RES.has(lk)) continue;
      if (lk === "set-cookie") continue; // do not leak upstream cookies
      try { outHeaders.append(k, v); } catch { /* skip */ }
    }
    const ctype = (upstream.headers.get("content-type") || "").toLowerCase();
    if (ctype.includes("text/html")) {
      let bodyText = await upstream.text();
      if (target.hostname.includes("duckduckgo") && isDDGChallenge(bodyText)) {
        return challengeResponse(null, url.href, target.toString());
      }
      const selfBase = url.origin + url.pathname;
      const toProxy = (abs) => selfBase + "?url=" + encodeURIComponent(abs);
      const dec = (enc) => decodeURIComponent(String(enc).replace(/\+/g, " "));
      bodyText = bodyText.replace(/href="\/\/duckduckgo\.com\/html\/\?uddg=([^"&]+)"/g, (m, enc) => { try { return `href="${toProxy(dec(enc))}"`; } catch (e) { return m; } });
      bodyText = bodyText.replace(/href="\/html\/\?uddg=([^"&]+)"/g, (m, enc) => { try { return `href="${toProxy(dec(enc))}"`; } catch (e) { return m; } });
      bodyText = bodyText.replace(/href="(\/(html|lite)\/[^"]*)"/g, (m, p1) => { try { return `href="${toProxy(new URL(p1, target).toString())}"`; } catch (e) { return m; } });
      const rwHeaders = new Headers();
      for (const kv of outHeaders) {
        if (kv[0].toLowerCase() === "content-length") continue;
        try { rwHeaders.append(kv[0], kv[1]); } catch (e) {}
      }
      return new Response(bodyText, { status: upstream.status, headers: rwHeaders });
    }
    // No framing restrictions of our own; allow the Pages frontend to frame us.
    outHeaders.set("Access-Control-Allow-Origin", "*");

    return new Response(upstream.body, { status: upstream.status, headers: outHeaders });
  },
};
