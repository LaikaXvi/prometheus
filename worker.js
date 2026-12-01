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
const STRIP_RES = new Set(["content-security-policy", "content-security-policy-report-only", "x-frame-options", "report-to", "nel"]);

// A DDG bot-check ("anomaly" captcha) can never complete through the proxy:
// its images/cookies/tokens belong to the Worker's egress session, so serve
// our own interstitial instead of a broken captcha.
// Marginalia (old text UI) answers plain GETs with no captcha — only a ~2s
// politeness wait redeemed via an sst token. Server-side flow: wait page ->
// sleep -> redeem -> parse result cards -> render our own results page so
// everything stays inside the proxy.
// Brave Search API: official JSON, own index, no scraping or bot-walls.
// Needs a free API key stored as a Worker secret named BRAVE_KEY.
async function braveSearch(qq, url, env, page) {
  const ctrl = new AbortController();
  const to = setTimeout(() => ctrl.abort(), 12000);
  try {
    const r = await fetch("https://api.search.brave.com/res/v1/web/search?q=" + encodeURIComponent(qq) + "&count=9&offset=" + ((page - 1) * 9) + "&safesearch=moderate&text_decorations=false&result_filter=web", {
      headers: { "Accept": "application/json", "X-Subscription-Token": env.BRAVE_KEY },
      signal: ctrl.signal,
    });
    if (!r.ok) return null;
    const j = await r.json();
    const raw = (j && j.web && Array.isArray(j.web.results)) ? j.web.results : [];
    const items = raw.filter((x) => x && typeof x.url === "string").map((x) => ({
      url: x.url,
      title: String(x.title || x.url).slice(0, 150),
      desc: String(x.description || "").slice(0, 300),
    }));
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
    const d = b[1].match(/<p class="description">([\s\S]*?)<\/p>/);
    items.push({ url: u[1], title: t ? strip(t[1]).slice(0, 150) || u[1] : u[1], desc: d ? strip(d[1]).slice(0, 300) : "" });
  }
  return items;
}
function renderWebResults(items, qq, url, source, page, hasMore, maxPage, force) {
  items = (items || []).filter((it) => it && /^https?:\/\//.test(it.url)).slice(0, 12);
  if (!items.length && !force) return null;
  page = Math.min(99, Math.max(1, page | 0 || 1));
  const selfBase = url.origin + url.pathname;
  const cards = items.length ? items.map((it, i) =>
    `<div class="r"><div class="n">${i + 1}</div><div><a class="t" href="${escHtml(selfBase + "?url=" + encodeURIComponent(it.url))}">${escHtml(it.title)}</a>`
    + `<div class="u">${escHtml(it.url.length > 80 ? it.url.slice(0, 80) + "\u2026" : it.url)}</div>`
    + (it.desc ? `<div class="d">${escHtml(it.desc)}</div>` : "") + `</div></div>`).join("") : '<p class="none">No more results on this page. Head back with Prev.</p>';
  const pageHtml = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">`
    + `<meta name="viewport" content="width=device-width,initial-scale=1">`
    + `<title>${escHtml(qq)} - Prometheus Search</title>`
    + `<style>body{background:#0a0f0a;color:#c9e6c9;font-family:system-ui,sans-serif;margin:0;padding:24px}`
    + chromeCss() + heroCss()
    + `.wrap{max-width:720px;margin:0 auto}`
    + `.r{display:flex;gap:12px;margin-bottom:20px}.n{color:#2f7a3f;font-weight:700}`
    + `a.t{color:#7dd3a8;font-size:16px;font-weight:600;text-decoration:none}a.t:hover{text-decoration:underline}`
    + `.u{color:#4ade80;font-size:12px;margin:2px 0;word-break:break-all}.d{font-size:13px;line-height:1.5;color:#a9cfa9}`
    + `.src{margin-top:28px;font-size:12px;color:#2f7a3f}`
    + `.pager{display:flex;gap:8px;justify-content:center;margin:28px 0 8px;flex-wrap:wrap}`
    + `.pg{padding:8px 14px;border:1px solid #1f5c2e;border-radius:8px;color:#4ade80;text-decoration:none;font-size:14px}`
    + `.pg.cur{background:#16a34a;color:#fff;border-color:#16a34a}.none{color:#6a9a6a;font-size:14px}.gap{color:#2f7a3f;padding:8px 2px}</style></head>`
    + `<body><div class="wrap"><div id="rhero">${heroHtml(selfBase, qq, true)}</div><script>try{if(window.self!==window.top){document.getElementById('rhero').style.display='none'}}catch(e){}</script>`
    + cards
    + pagerHtml(selfBase, qq, page, !!hasMore, maxPage)
    + `<div class="src">Results via ${escHtml(source)}, rendered inside the proxy. Result links open inside the proxy.</div><script>try{parent.postMessage({prometheus:"nav",home:false},"*")}catch(e){}</script>`
    + `</div></body></html>`;
  const res = new Response(pageHtml, { status: 200, headers: { "content-type": "text/html; charset=utf-8", "Access-Control-Allow-Origin": "*" } });
  try {
    const cache = caches.default;
    cache.put(new Request(selfBase + "?q=" + encodeURIComponent(qq) + "&p=" + page), res.clone()).catch(() => {});
  } catch (e) {}
  return res;
}
// Full YouTube watch rendering inside the proxy: YouTube's own JS can't run
// here (absolute-URL resources bypass us, reCAPTCHA v3 is domain-locked, and
// innertube starves datacenter IPs). So we parse the server-rendered data out
// of the watch HTML and render our own complete watch page: working player,
// title, author, views, description, and Up Next.
function extractJsonVar(html, name) {
  const key = name + " = ";
  const i = html.indexOf(key);
  if (i < 0) return null;
  let j = html.indexOf("{", i);
  if (j < 0) return null;
  let depth = 0, k = j, instr = false, esc = false;
  while (k < html.length) {
    const c = html[k];
    if (instr) {
      if (esc) esc = false;
      else if (c === "\\") esc = true;
      else if (c === '"') instr = false;
    } else {
      if (c === '"') instr = true;
      else if (c === "{") depth++;
      else if (c === "}") { depth--; if (depth === 0) return html.slice(j, k + 1); }
    }
    k++;
  }
  return null;
}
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
  let watchHtml = "";
  try {
    const ctrl = new AbortController();
    const to = setTimeout(() => ctrl.abort(), 15000);
    const r = await fetch(target.toString(), {
      headers: {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
        "Accept-Language": "en-US,en;q=0.9",
      },
      signal: ctrl.signal,
    });
    clearTimeout(to);
    if (r.ok) watchHtml = await r.text();
  } catch (e) {}
  let title = "YouTube video " + vid, author = "", views = "", desc = "";
  let category = "", likes = "", familySafe = "", license = "standard";
  const related = [];
  if (watchHtml) {
    try {
      const pr = extractJsonVar(watchHtml, "ytInitialPlayerResponse");
      if (pr) {
        const vd = (JSON.parse(pr).videoDetails) || {};
        if (vd.title) title = String(vd.title).slice(0, 150);
        if (vd.author) author = String(vd.author).slice(0, 100);
        if (vd.viewCount) views = String(vd.viewCount);
        if (vd.shortDescription) desc = String(vd.shortDescription).slice(0, 2000);
        try {
          const mf = (JSON.parse(pr).microformat || {}).playerMicroformatRenderer || {};
          if (mf.category) category = String(mf.category).slice(0, 60);
          if (mf.likeCount) likes = String(mf.likeCount);
          if (typeof mf.isFamilySafe === "boolean") familySafe = mf.isFamilySafe ? "Family safe" : "Not family safe";
        } catch (e) {}
        try {
          const hay = ((vd.shortDescription || "") + "\n" + watchHtml.slice(0, 400000));
          if (/creative commons|reuse allowed|\bcc[ -]?by\b/i.test(hay)) license = "cc";
          else if (/standard youtube license/i.test(hay)) license = "standard-explicit";
        } catch (e) {}
      }
    } catch (e) {}
    try {
      const seen = new Set([vid]);
      const re = /"compactVideoRenderer":\{"videoId":"([A-Za-z0-9_-]{11})"/g;
      let m;
      while ((m = re.exec(watchHtml)) && related.length < 10) {
        if (seen.has(m[1])) continue;
        seen.add(m[1]);
        const slice = watchHtml.slice(m.index, m.index + 1200);
        let t = "";
        const ts = slice.match(/"simpleText":"((?:[^"\\]|\\.)*)"/)
          || slice.match(/"runs":\[\{"text":"((?:[^"\\]|\\.)*)"/);
        if (ts) { try { t = JSON.parse('"' + ts[1] + '"'); } catch (e) { t = ts[1]; } }
        related.push({ id: m[1], title: (t || m[1]).slice(0, 100) });
      }
    } catch (e) {}
  }
  if (!watchHtml) {
    try {
      const r = await fetch("https://www.youtube.com/oembed?url=" + encodeURIComponent("https://www.youtube.com/watch?v=" + vid) + "&format=json", {
        headers: { "User-Agent": "Mozilla/5.0 PrometheusProxy/1.0" },
      });
      if (r.ok) {
        const j = await r.json();
        if (j && j.title) title = String(j.title).slice(0, 150);
        if (j && j.author_name) author = String(j.author_name).slice(0, 100);
      }
    } catch (e) {}
  }
  const selfBase = url.origin + url.pathname;
  const upNext = related.map((r) =>
    `<a class="up" href="${escHtml(selfBase + "?url=" + encodeURIComponent("https://www.youtube.com/watch?v=" + r.id))}">`
    + `<img loading="lazy" src="${escHtml("https://i.ytimg.com/vi/" + r.id + "/mqdefault.jpg")}">`
    + `<span>${escHtml(r.title)}</span></a>`).join("");
  const page = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">`
    + `<meta name="viewport" content="width=device-width,initial-scale=1">`
    + `<title>${escHtml(title)} - Prometheus</title>`
    + `<style>body{background:#0a0f0a;color:#c9e6c9;font-family:system-ui,sans-serif;margin:0;padding:24px}`
    + `.wrap{max-width:1060px;margin:0 auto}.main{display:grid;grid-template-columns:1fr;gap:24px}`
    + `@media(min-width:900px){.main{grid-template-columns:1fr 320px}}`
    + `h1{color:#e6f5e6;font-size:18px;margin:0 0 4px}.by{color:#4ade80;font-size:13px;margin-bottom:6px}`
    + `.views{color:#6a9a6a;font-size:12px;margin-bottom:12px}`
    + `.player{position:relative;padding-top:56.25%;border-radius:12px;overflow:hidden;border:1px solid #1f5c2e;background:#000;margin-bottom:14px}`
    + `.player iframe{position:absolute;top:0;left:0;width:100%;height:100%;border:0}`
    + `.meta{color:#6a9a6a;font-size:12px;margin-bottom:10px}`
    + `.lic{border-radius:8px;padding:10px 14px;font-size:13px;margin:0 0 12px;line-height:1.5}`
    + `.lic.cc{background:#0f2b16;border:1px solid #16a34a;color:#7dd3a8}`
    + `.lic.std{background:#221014;border:1px solid #7f2d2d;color:#e0a0a0}`
    + `.desc{background:#0e160e;border:1px solid #1f5c2e;border-radius:8px;padding:12px 14px;font-size:13px;line-height:1.6;white-space:pre-wrap;color:#a9cfa9}`
    + `.up{display:flex;gap:10px;margin-bottom:12px;text-decoration:none;color:#c9e6c9}`
    + `.up img{width:150px;border-radius:8px}.up span{font-size:13px;line-height:1.4}`
    + `.up:hover span{text-decoration:underline}h2{color:#4ade80;font-size:15px;margin:0 0 12px}`
    + `.row{margin-top:16px}`
    + chromeCss() + `</style></head>`
    + `<body><div class="wrap">${homeBar(url.origin + url.pathname, "")}<div class="main"><div>`
    + `<div class="player"><iframe src="https://www.youtube-nocookie.com/embed/${vid}" allowfullscreen allow="accelerometer; autoplay; clipboard-write; encrypted-media; gyroscope; picture-in-picture"></iframe></div>`
    + `<h1>${escHtml(title)}</h1>`
    + (author ? `<div class="by">${escHtml(author)}</div>` : "")
    + (views ? `<div class="views">${escHtml(Number(views).toLocaleString("en-US"))} views</div>` : "")
    + ((category || likes || familySafe) ? `<div class="meta">${escHtml([category, likes ? Number(likes).toLocaleString("en-US") + " likes" : "", familySafe].filter(Boolean).join(" \u2022 "))}</div>` : "")
    + (license === "cc"
      ? `<div class="lic cc">\u2713 Creative Commons (reuse allowed) &mdash; still verify on YouTube before reuse.</div>`
      : `<div class="lic std">${license === "standard-explicit" ? "Standard YouTube License" : "Standard YouTube License (assumed &mdash; no CC mark found)"} &mdash; reuse requires the owner&apos;s permission.</div>`)
    + (desc ? `<div class="desc">${escHtml(desc)}</div>` : "")
    + `</div><div><h2>Up next</h2>${upNext || "<p>Related videos unavailable.</p>"}`
    + `<div class="row"><a style="color:#4ade80" href="${escHtml(target.toString())}" target="_blank" rel="noopener">Open on YouTube</a></div><script>try{parent.postMessage({prometheus:"nav",home:false},"*")}catch(e){}</script>`
    + `</div></div></div></body></html>`;
  return new Response(page, { status: 200, headers: { "content-type": "text/html; charset=utf-8", "Access-Control-Allow-Origin": "*" } });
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
function isYouTubeHost(h) {
  h = h.toLowerCase();
  return h === "youtube.com" || h === "www.youtube.com" || h === "m.youtube.com" || h === "youtu.be";
}
function isYouTubeHome(target) {
  return isYouTubeHost(target.hostname) && (target.pathname === "/" || target.pathname === "");
}
function isYouTubeSearch(target) {
  return isYouTubeHost(target.hostname) && target.pathname === "/results" && target.searchParams.has("search_query");
}
function youTubeHomePage(url) {
  const selfBase = url.origin + url.pathname;
  const page = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">`
    + `<meta name="viewport" content="width=device-width,initial-scale=1">`
    + `<title>YouTube - Prometheus</title>`
    + `<style>body{background:#0a0f0a;color:#c9e6c9;font-family:system-ui,sans-serif;margin:0;padding:24px}`
    + chromeCss()
    + `.wrap{max-width:640px;margin:0 auto}</style></head>`
    + `<body><div class="wrap">${homeBar(selfBase, "")}`
    + `<div style="text-align:center;padding:48px 0 0"><h1 style="color:#e6f5e6;font-size:34px;margin:0 0 6px">YouTube</h1>`
    + `<p style="color:#6a9a6a;font-size:14px;margin:0 0 24px">Search videos, rendered inside the proxy.</p>`
    + `<form action="${escHtml(selfBase)}" method="get"><div style="display:flex;gap:8px"><input name="ytq" value="" placeholder="Search YouTube" autocomplete="off" style="flex:1;padding:14px 18px;border-radius:12px;border:1px solid #1f5c2e;background:#0e160e;color:#e6f5e6;font-size:16px"><button type="submit" style="padding:14px 26px;border-radius:12px;border:0;background:#16a34a;color:#fff;font-weight:700;cursor:pointer;font-size:16px">Go</button></div></form>`
    + `</div></div><script>try{parent.postMessage({prometheus:"nav",home:false},"*")}catch(e){}</script></body></html>`;
  return new Response(page, { status: 200, headers: { "content-type": "text/html; charset=utf-8", "Access-Control-Allow-Origin": "*" } });
}
function extractYouTubeSearch(html) {
  const out = [];
  const seen = new Set();
  const re = /"videoRenderer":\{"videoId":"([A-Za-z0-9_-]{11})"/g;
  let m;
  const unq = (x) => { try { return JSON.parse('"' + x + '"'); } catch (e) { return x; } };
  while ((m = re.exec(html)) && out.length < 20) {
    const id = m[1];
    if (seen.has(id)) continue;
    const slice = html.slice(m.index, m.index + 2500);
    const t = slice.match(/"title":\{"runs":\[{"text":"((?:[^"\\]|\\.)*)"/);
    const title = t ? unq(t[1]).slice(0, 120) : id;
    let ch = "";
    const lb = slice.match(/"longBylineText":\{"runs":\[{"text":"((?:[^"\\]|\\.)*)"/) || slice.match(/"shortBylineText":\{"runs":\[{"text":"((?:[^"\\]|\\.)*)"/);
    if (lb) ch = unq(lb[1]).slice(0, 80);
    let views = "";
    const vc = slice.match(/"viewCountText":\{"simpleText":"((?:[^"\\]|\\.)*)"/);
    if (vc) views = unq(vc[1]).slice(0, 60);
    let dur = "";
    const ln = slice.match(/"lengthText":\{"simpleText":"((?:[^"\\]|\\.)*)"/);
    if (ln) dur = unq(ln[1]).slice(0, 20);
    let thumb = "https://i.ytimg.com/vi/" + id + "/mqdefault.jpg";
    const th = slice.match(/"url":"(https:\/\/i\.ytimg\.com\/vi\/[^"]+)"/);
    if (th) thumb = unq(th[1]);
    seen.add(id);
    out.push({ id, title, ch, views, dur, thumb });
  }
  return out;
}
function youTubeSearchPage(items, qq, url) {
  const selfBase = url.origin + url.pathname;
  const cards = items.map((it) =>
    `<a class="yt" href="${escHtml(selfBase + "?url=" + encodeURIComponent("https://www.youtube.com/watch?v=" + it.id))}">`
    + `<span class="th"><img loading="lazy" src="${escHtml(it.thumb)}"><span class="du">${escHtml(it.dur)}</span></span>`
    + `<span class="ti">${escHtml(it.title)}</span>`
    + `<span class="me">${escHtml([it.ch, it.views].filter(Boolean).join(" \u2022 "))}</span></a>`).join("");
  const page = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">`
    + `<meta name="viewport" content="width=device-width,initial-scale=1">`
    + `<title>${escHtml(qq)} - YouTube - Prometheus</title>`
    + `<style>body{background:#0a0f0a;color:#c9e6c9;font-family:system-ui,sans-serif;margin:0;padding:24px}`
    + chromeCss()
    + `.wrap{max-width:900px;margin:0 auto}.grid{display:grid;grid-template-columns:1fr;gap:20px}`
    + `@media(min-width:700px){.grid{grid-template-columns:1fr 1fr}}`
    + `a.yt{display:block;text-decoration:none;color:#c9e6c9}`
    + `.th{position:relative;display:block;border-radius:10px;overflow:hidden;border:1px solid #1f5c2e;background:#000}`
    + `.th img{width:100%;display:block;aspect-ratio:16/9;object-fit:cover}`
    + `.du{position:absolute;right:8px;bottom:8px;background:rgba(0,0,0,.8);color:#fff;font-size:12px;padding:2px 6px;border-radius:4px}`
    + `.ti{display:block;color:#e6f5e6;font-size:15px;font-weight:600;margin:8px 0 2px;line-height:1.4}`
    + `.me{display:block;color:#6a9a6a;font-size:12px}</style></head>`
    + `<body><div class="wrap">${homeBar(selfBase, "")}`
    + `<div class="grid">${cards || "<p>No results found.</p>"}</div>`
    + `</div><script>try{parent.postMessage({prometheus:"nav",home:false},"*")}catch(e){}</script></body></html>`;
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

    const ytq = url.searchParams.get("ytq");
    if (ytq && ytq.trim()) {
      const selfYt = url.origin + url.pathname;
      return Response.redirect(selfYt + "?url=" + encodeURIComponent("https://www.youtube.com/results?search_query=" + ytq.trim()), 302);
    }
    const qq = url.searchParams.get("q");
    if (qq) {
      const page = Math.min(99, Math.max(1, parseInt(url.searchParams.get("p") || "1", 10) || 1));
      const cacheKey = new Request(url.origin + url.pathname + "?q=" + encodeURIComponent(qq) + "&p=" + page);
      if (looksLikeUrl(qq)) {
        const selfBase0 = url.origin + url.pathname;
        return Response.redirect(selfBase0 + "?url=" + encodeURIComponent(asUrl(qq)), 302);
      }
      try {
        const hit = await caches.default.match(cacheKey);
        if (hit) return hit;
      } catch (e) {}
      try {
        if (env && env.BRAVE_KEY) {
          const bres = page <= 2 ? await braveSearch(qq, url, env, page) : null;
          if (bres && bres.items.length) return renderWebResults(bres.items.slice(0, 9), qq, url, "Brave", page, true, 99);
        }
      } catch (e) { /* fall through to Marginalia */ }
      try {
        const mres = await marginaliaSearch(qq, url, page);
        if (mres && mres.items.length) {
          const rendered = renderWebResults(mres.items.slice(0, 12), qq, url, "Marginalia", page, true, 99);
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
      return Response.redirect(selfBase0 + "?url=" + encodeURIComponent(ddg), 302);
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

    // Same-origin fallback: relative subresources and API calls from an
    // already-proxied page (e.g. YouTube's /youtubei/*, /s/*, images) carry no
    // ?url= of their own. Resolve them against the ?url= found in Referer,
    // restricted to that same origin so this can't become an open relay.
    if (!url.searchParams.has("url") && !url.searchParams.has("q") && url.pathname !== "/") {
      const ref = request.headers.get("Referer") || "";
      let refTarget = null;
      try {
        const refUrl = new URL(ref);
        const rt = refUrl.searchParams.get("url");
        if (rt) refTarget = new URL(rt);
      } catch (e) {}
      if (!refTarget) {
        return new Response("Not found. Open pages through ?url=<encoded-target>.", { status: 404 });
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
        if (HOP_HEADERS.has(lk) || STRIP_REQ.has(lk) || lk === "cookie") continue;
        try { fwd.set(k, v); } catch (e) {}
      }
      fwd.set("Referer", sub.origin + "/");
      const refBase = new URL(ref).origin + new URL(ref).pathname;
      let subUp;
      try {
        subUp = await fetch(sub.toString(), { method: request.method, headers: fwd, redirect: "manual" });
      } catch (e) {
        return new Response("Upstream fetch failed.", { status: 502 });
      }
      const sloc = subUp.headers.get("location");
      if (sloc && subUp.status >= 300 && subUp.status < 400) {
        let abs;
        try { abs = new URL(sloc, sub).toString(); } catch { abs = sloc; }
        const out = new Headers();
        out.set("location", refBase + "?url=" + encodeURIComponent(abs));
        return new Response(null, { status: subUp.status, headers: out });
      }
      const outH = new Headers();
      for (const [k, v] of subUp.headers) {
        const lk = k.toLowerCase();
        if (HOP_HEADERS.has(lk) || STRIP_RES.has(lk)) continue;
        if (lk === "set-cookie" || lk === "content-length") continue;
        try { outH.append(k, v); } catch (e) {}
      }
      outH.set("Access-Control-Allow-Origin", "*");
      return new Response(subUp.body, { status: subUp.status, headers: outH });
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
    if (isYouTubeHome(target)) return youTubeHomePage(url);
    if (isYouTubeSearch(target)) {
      let sHtml = "";
      try {
        const ctrl = new AbortController();
        const to = setTimeout(() => ctrl.abort(), 15000);
        const sr = await fetch(target.toString(), {
          headers: {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
            "Accept-Language": "en-US,en;q=0.9",
          },
          signal: ctrl.signal,
        });
        clearTimeout(to);
        if (sr.ok) sHtml = await sr.text();
      } catch (e) {}
      const sItems = sHtml ? extractYouTubeSearch(sHtml) : [];
      if (sItems.length) return youTubeSearchPage(sItems, target.searchParams.get("search_query") || "", url);
    }
    // Full in-proxy watch page (title, player, description, Up Next).
    // YouTube's own scripts can't run here (domain-locked captcha, absolute
    // resources, starved APIs), so we render from its server-side data.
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
        return challengeResponse(null, url.href, target.toString(), url.origin + url.pathname);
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
