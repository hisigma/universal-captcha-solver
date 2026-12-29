<div align="center">

# Universal Captcha Solver

<picture>
  <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/hisigma/universal-captcha-solver/main/assets/banner-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/hisigma/universal-captcha-solver/main/assets/banner.svg">
  <img src="https://raw.githubusercontent.com/hisigma/universal-captcha-solver/main/assets/banner.svg" alt="Universal Captcha Solver — hCaptcha, reCAPTCHA, ALTCHA and Cloudflare behind one local HTTP API">
</picture>

<br>
<br>

[![Types: hCaptcha, reCAPTCHA, ALTCHA, Cloudflare](https://img.shields.io/badge/types-hCaptcha%20%C2%B7%20reCAPTCHA%20%C2%B7%20ALTCHA%20%C2%B7%20Cloudflare-6c5ce7?style=flat-square)](#captcha-types)
[![API](https://img.shields.io/badge/API-POST%20%2Fsolve-auto-00a68f?style=flat-square)](#endpoints)
[![Self-hosted](https://img.shields.io/badge/self--hosted-local%20%C2%B7%20no%20billing-4f6f9e?style=flat-square)](#run)
[![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)](requirements.txt)
[![License: MIT](https://img.shields.io/badge/license-MIT-4c8c6a?style=flat-square)](LICENSE)
[![Stars](https://img.shields.io/github/stars/hisigma/universal-captcha-solver?style=flat-square&color=c1943a)](https://github.com/hisigma/universal-captcha-solver/stargazers)
[![Last commit](https://img.shields.io/github/last-commit/hisigma/universal-captcha-solver?style=flat-square&color=4f6f9e)](https://github.com/hisigma/universal-captcha-solver/commits/main)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-b26a8a?style=flat-square)](https://github.com/hisigma/universal-captcha-solver/pulls)

<br>

**A captcha solving service that runs on your own machine.** One HTTP endpoint, four captcha families, no cloud account and no per-solve billing. Point your automation at it and get a token back.

**[Jump to install →](#install)** · **[Read the API →](docs/API.md)** · **[How it works →](#how-it-works)**

</div>

---

> **In one line**
> `POST http://127.0.0.1:5050/solve-auto` with `{"url": "..."}` → `{"token": "P1_..."}`
> Inject the token into the page field, submit, done.

## Contents

- [Why](#why)
- [Captcha types](#captcha-types)
- [Endpoints](#endpoints)
- [Install](#install)
- [Run](#run)
- [Client examples](#client-examples)
- [Configuration](#configuration)
- [How it works](#how-it-works)
- [Models](#models)
- [Failure modes and expectations](#failure-modes-and-expectations)
- [Project layout](#project-layout)
- [Troubleshooting](#troubleshooting)
- [FAQ](#faq)
- [Contributing](#contributing)
- [License](#license)

## Why

Hosted captcha services charge per solve and add a network hop plus a third party between
your script and the page. This is the opposite: a process on `127.0.0.1` that opens the
page in a real stealth browser, solves the challenge with local vision models, and hands
the token back over HTTP. Your IP, your data, your rate limit.

It exists because scraping and form automation keep dying at the same wall, and the
alternatives are either expensive, closed, or a brittle copy of someone's script.

## Captcha types

| Type | Solved by | Status |
|---|:---:|:---:|
| **hCaptcha** | vision model picking the tiles (Impulse / YOLOv5), audio fallback | ✅ |
| **reCAPTCHA v2** | vision point-and-click on a trained YOLO model, audio fallback | ✅ |
| **ALTCHA** | proof-of-work solver | ✅ |
| **Cloudflare** | Managed Challenge / Turnstile: real Edge/Chrome + real Win32 click (`cloudflare_solver/`, Windows worker) → `cf_clearance` | ✅ |
| **Auto** | detects which one is on the page and routes it | ✅ |
| reCAPTCHA v3 | score only, no challenge to solve | — |
| DataDome / GeeTest | not implemented | — |

## Endpoints

| Method | Route | Body | Auth |
|---|---|---|---|
| `POST` | `/solve-auto` | `{ "url": "..." }` | key if configured |
| `POST` | `/solve` | `{ "url": "..." }` — hCaptcha | key if configured |
| `POST` | `/solve-recaptcha` | `{ "url": "...", "sitekey": "..." }` | key if configured |
| `POST` | `/solve-vision` | `{ "url": "...", "sitekey": "..." }` | key if configured |
| `POST` | `/solve-altcha` | `{ "url": "..." }` | key if configured |
| `POST` | `/solve-cloudflare` | `{ "url": "..." }` — delegates to the Windows worker | key if configured |
| `GET` | `/health` | — | always open |

```json
{ "token": "P1_eyJhbGciOi...", "status": "resolved", "elapsed_ms": 8231, "request_id": "2d9f..." }
```

Full request/response contract, error codes and injection rules: **[docs/API.md](docs/API.md)**.

## Install

Requires **Python 3.10+** and a Chrome/Chromium binary.

```bash
git clone https://github.com/hisigma/universal-captcha-solver.git
cd universal-captcha-solver
pip install -r requirements.txt
```

The three solver packages (`impulse`, `vision_ai_recaptcha_solver`,
`recaptcha_domain_replicator`) ship **inside `vendor/`** — nothing extra to install for
them.

Download the models first — they are too large for GitHub:

```bash
mkdir -p models && cd models
curl -LO https://arescentral.duckdns.org/captcha-models/recaptcha_classification_57k.onnx
curl -LO https://arescentral.duckdns.org/captcha-models/yolo12x.pt
curl -LO https://arescentral.duckdns.org/captcha-models/yolov5s.pt
curl -LO https://arescentral.duckdns.org/captcha-models/SHA256SUMS.txt
sha256sum -c SHA256SUMS.txt
```

No browser installed? `python -m playwright install chromium` or set `SOLVER_CHROME` to an
existing binary.

## Run

```bash
python captcha_solver.py
```

```
 * captcha solver listening on 127.0.0.1:5050
```

```bash
curl -s -X POST http://127.0.0.1:5050/solve-auto \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://example.com/form"}'
```

It binds to loopback only. Behind a reverse proxy, protect it with `SOLVER_API_KEY`.

## Cloudflare solver (Windows worker)

Cloudflare Managed Challenge / Turnstile is solved by a dedicated worker in
`cloudflare_solver/`, because it needs what only a real desktop browser on a residential
IP provides: an offscreen Edge/Chrome window driven over CDP and a **real Win32 click**
(`SetCursorPos` + `mouse_event`) on the checkbox, which clears the challenge and returns a
fresh `cf_clearance` cookie. Datacenter/VPS IPs usually loop the challenge even with a real
browser, so the worker runs on Windows and the main service proxies to it.

The worker is optional — hCaptcha, reCAPTCHA and ALTCHA keep working without it.

```bat
cd cloudflare_solver
npm install
node cloudflare_service.cjs
```

It listens on `127.0.0.1:8155`. Then call the main service:

```bash
curl -s -X POST http://127.0.0.1:5050/solve-cloudflare \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://example.com/protected-page"}'
```

The response carries `cookies` (including `cf_clearance`) and the matching `user_agent`
to reuse in your follow-up requests. The browser stays offscreen (`-2400,0`), moves to
`(0,0)` only for the click, and returns focus to your previous window immediately after.
Full worker API and environment variables: **[cloudflare_solver/README.md](cloudflare_solver/README.md)**.

## Client examples

<table>
<tr><td><b>Python</b></td><td><b>Node / Playwright</b></td></tr>
<tr>
<td>

```python
import requests

r = requests.post(
    "http://127.0.0.1:5050/solve-auto",
    json={"url": url}, timeout=180,
)
token = r.json()["token"]

page.evaluate("""(t) => {
  const a = document.querySelector('[name="h-captcha-response"]');
  if (a) { a.value = t; a.dispatchEvent(new Event('change', {bubbles: true})); }
}""", token)
```

</td>
<td>

```js
const r = await fetch("http://127.0.0.1:5050/solve-auto", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ url: page.url() }),
});
const { token } = await r.json();

await page.evaluate((t) => {
  const el = document.querySelector('[name="h-captcha-response"]');
  if (el) { el.value = t; el.dispatchEvent(new Event("change", { bubbles: true })); }
}, token);
```

</td>
</tr>
</table>

## Configuration

Everything through environment variables. Nothing hardcoded, no config file required.

| Variable | Default | Meaning |
|---|---|---|
| `SOLVER_PORT` | `5050` | listening port |
| `SOLVER_CHROME` | auto-detect | Chrome/Chromium binary |
| `SOLVER_DRIVER` | empty | chromedriver path; empty → undetected-chromedriver fetches it |
| `SOLVER_EXEC_TIMEOUT` | `120` | seconds allowed per solve |
| `SOLVER_CLEANUP_TIMEOUT` | `15` | seconds allowed for teardown |
| `SOLVER_HEADLESS` | `true` on Linux | run the browser without a window |
| `SOLVER_API_KEY` | empty | if set, clients must send `X-API-Key` |
| `YOLO_MODEL_PATH` | `models/yolo12x.pt` | detection model |
| `PROJECT_DIR` | current dir | working directory used by the vendored libraries |
| `CLOUDFLARE_SVC` | `http://127.0.0.1:8155` | URL of the Cloudflare worker (`cloudflare_solver/cloudflare_service.cjs`) |

Copy `.env.example` to `.env` and `run.sh` (or `run.bat` on Windows) loads it.

## How it works

```
client ──POST {url}──► Flask service ──spawn──► child process
                                                     │
                          stealth Chrome opens the page
                          widget located → challenge solved
                          (vision model · audio fallback · PoW)
                                                     │
client ◄── {token} ──────── cleanup, exit code ◄──────┘
```

**Process isolation is the central design choice.** Every solve runs in its own child
process. A hung browser, a driver crash or an infinite `WebDriverWait` kills only that
job — the service keeps serving. The parent enforces two separate budgets (execution and
cleanup) and terminates only that job's process tree, never another Chrome on the box.

Safety built in:

- URL validation blocking `file://`, `data:`, SSRF, private/loopback/link-local/reserved addresses
- one solve at a time — returns `503` when busy instead of queueing invisibly
- `WebDriverWait` instead of fixed sleeps, so fast pages return fast
- request id on every log line, stage of the failure and worker exit code recorded
- tokens are never written to logs
- optional constant-time API key check

More detail in **[docs/API.md](docs/API.md)**.

## Models

| File | Size | Purpose |
|---|---|---|
| `recaptcha_classification_57k.onnx` | 109 MB | reCAPTCHA tile classification |
| `yolo12x.pt` | 114 MB | reCAPTCHA point-and-click detection |
| `yolov5s.pt` | 15 MB | hCaptcha tile detection |

They live in `models/` next to the script. Hosted downloads (GitHub rejects >100 MB
files):

- https://arescentral.duckdns.org/captcha-models/recaptcha_classification_57k.onnx
- https://arescentral.duckdns.org/captcha-models/yolo12x.pt
- https://arescentral.duckdns.org/captcha-models/yolov5s.pt
- checksums: https://arescentral.duckdns.org/captcha-models/SHA256SUMS.txt

Expect ~250 MB resident once loaded. Give the box 2 GB or more.

## Failure modes and expectations

This is a local solver, not an oracle. What to expect:

- **IP reputation dominates.** A clean residential IP solves far more than a datacenter
  one. If everything fails, suspect the IP before the code.
- **reCAPTCHA can still challenge your page** after a valid token, if it already scored
  the session low.
- **Some sites are simply undefeatable locally** — Enterprise, Arkose, Kasada.
- **One solve takes seconds to a minute.** Timeouts are normal, not a bug.
- **The models are heavy**: first request pays the load cost.

## Project layout

```
captcha_solver.py     the service (single file)
cloudflare_solver/    Cloudflare worker (Node + Edge/Chrome + Win32 click, Windows)
docs/API.md           full HTTP reference
vendor/               vendored solver packages (imported via sys.path)
  impulse/                      hCaptcha vision solver
  vision_ai_recaptcha_solver/   reCAPTCHA point-and-click solver
  recaptcha_domain_replicator/  reCAPTCHA frame replicator
models/               downloaded models (gitignored)
run.sh · run.bat      launchers
```

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `503 busy` | another solve is running — wait, or run two instances on different ports |
| `400 url rejected` | private/loopback address — expose it publicly or use a hostname |
| `504 timeout` | raise `SOLVER_EXEC_TIMEOUT`; slow pages and heavy widgets need more |
| Chrome never opens | set `SOLVER_CHROME` explicitly; on a headless server keep `SOLVER_HEADLESS=true` and run under `xvfb-run` |
| `ModuleNotFoundError: torch` | `pip install -r requirements.txt` was not run |
| Solves suddenly stop working | IP blocked — rotate the connection or add a proxy |
| `yolo12x.pt not found` | models not downloaded — see [Models](#models) |
| `503 Cloudflare worker offline` | start `cloudflare_solver/cloudflare_service.cjs` on the Windows box, or point `CLOUDFLARE_SVC` at it |
| Cloudflare challenge loops forever | datacenter/VPS IP — run the worker on a residential connection; adjust `CLOUDFLARE_CLICK_POINTS` if the layout differs |

## FAQ

**Do I need a GPU?** No. CPU inference works, just slower.

**Can I run it in Docker?** Yes — it is a normal Python process; mount `models/` and a
Chrome binary.

**Does it work on Windows?** Yes, `run.bat` + `SOLVER_HEADLESS=false`.

**Can several scripts share one instance?** Sequentially, yes. Concurrently, run one
instance per port.

**Why vendored packages?** They are not on PyPI in usable form; vendoring keeps the repo
cloneable and runnable.

**Does it work for Google Pay / payment forms?** Yes, that is what the vision path was
tuned against.

**Does Cloudflare work on a headless Linux server?** No — the Managed Challenge needs a
real desktop browser and a real click on a residential IP. Run the `cloudflare_solver/`
worker on a Windows machine (it can be behind an SSH tunnel) and set `CLOUDFLARE_SVC` to
its URL; the main Python service can stay wherever it is.

## Contributing

New captcha backend, better prompts, faster inference, docs fixes — all welcome. Open an
issue describing the target first for anything large, keep the single-file structure, and
make sure `python -m unittest discover` still passes.

## License

MIT — see [LICENSE](LICENSE). Vendored packages keep their own licenses inside `vendor/`.

<div align="center">
<br>

If this saved you a captcha-shaped headache, a ⭐ helps other people find it.

[![Star History Chart](https://api.star-history.com/svg?repos=hisigma/universal-captcha-solver&type=Date)](https://star-history.com/#hisigma/universal-captcha-solver&Date)

</div>
