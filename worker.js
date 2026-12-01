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
        if (ddgRes.status === 200) {
          const ctype0 = (ddgRes.headers.get("content-type") || "").toLowerCase();
          if (ctype0.includes("text/html")) {
            return new Response(rewriteSearchHtml(await ddgRes.text(), "https://html.duckduckgo.com/html/", url), {
              status: ddgRes.status,
              headers: { "content-type": "text/html; charset=utf-8", "Access-Control-Allow-Origin": "*" },
            });
          }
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
