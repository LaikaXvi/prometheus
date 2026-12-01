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
