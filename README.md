# Prometheus

Blank green page with an address bar that proxies whatever URL is entered.

Two parts (a proxy needs a backend - GitHub Pages alone can't do it):

1. **Frontend** (index.html + config.js) -> deploy to GitHub Pages.
   Served at https://laikaxvi.github.io/prometheus once Pages is enabled.
2. **Backend** (worker.js, Cloudflare Worker) -> does the actual fetching.

## 1. Deploy the Worker

    npm i -g wrangler
    wrangler login
    wrangler deploy   (in this repo dir)

Copy the *.workers.dev URL it prints. To add/remove proxied sites,
edit ALLOWED_HOSTS in worker.js (currently YouTube + thumbnails).

## 2. Point the frontend at it

    cp config.example.js config.js   (then set WORKER_URL inside)

Commit + push config.js.

## 3. Enable GitHub Pages

Repo Settings -> Pages -> Deploy from branch -> main / root.
Site appears at https://laikaxvi.github.io/prometheus

## Use

Type a URL (or open ?u=<url>) -> target loads through the Worker
in the frame below the bar.

Caveat: some targets (notably YouTube watch pages) resist framing or
require login-only streams regardless of proxying. The proxy itself
is faithful - it fetches and returns exactly what the target serves,
minus framing/security headers.
