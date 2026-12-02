# 🧩 Universal Captcha Solver — hCaptcha, reCAPTCHA and ALTCHA over HTTP

A self-hosted captcha service. Send it a URL, get back a token.

Runs as a local HTTP API so **any** client can use it — Playwright, Puppeteer, Selenium,
a Python bot, a browser extension, `curl`. One process, one port, no cloud account, no
per-solve billing.

<p>
<img alt="python" src="https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white">
<img alt="captcha" src="https://img.shields.io/badge/captcha-hCaptcha%20%7C%20reCAPTCHA%20%7C%20ALTCHA-6C5CE7">
<img alt="license" src="https://img.shields.io/badge/license-MIT-blue">
<img alt="self hosted" src="https://img.shields.io/badge/self--hosted-local-brightgreen">
</p>

## Captcha types

| Type | How it is solved |
|---|---|
| **hCaptcha** | vision model (Impulse / YOLOv5) picking the tiles, plus audio fallback |
| **reCAPTCHA v2** | vision-ai-recaptcha-solver with point-and-click on a trained YOLO model, plus audio fallback |
| **ALTCHA** | proof-of-work solver |
| **auto** | detects the captcha present on the page and routes it |

## Endpoints

| Method | Route | Body |
|---|---|---|
| `POST` | `/solve` | `{ "url": "https://site.com/form" }` — hCaptcha |
| `POST` | `/solve-auto` | `{ "url": ... }` — detects the type first |
| `POST` | `/solve-recaptcha` | `{ "url": ..., "sitekey": ... }` |
| `POST` | `/solve-vision` | `{ "url": ..., "sitekey": ... }` — reCAPTCHA via vision |
| `POST` | `/solve-altcha` | `{ "url": ... }` |
| `GET` | `/health` | service and dependency status |

Response:

```json
{ "token": "P1_eyJ...", "status": "resolved", "elapsed_ms": 8231, "request_id": "2d9f..." }
```

Clients inject `token` into the page field the site expects (`h-captcha-response`,
`g-recaptcha-response`) and submit. Full request/response reference in
[`docs/API.md`](docs/API.md).

## Models (download first)

The vision models are too large for GitHub, so they are hosted here:

| File | Size | Download |
|---|---|---|
| `recaptcha_classification_57k.onnx` | 109 MB | [download](https://arescentral.duckdns.org/captcha-models/recaptcha_classification_57k.onnx) |
| `yolo12x.pt` | 114 MB | [download](https://arescentral.duckdns.org/captcha-models/yolo12x.pt) |
| `yolov5s.pt` | 15 MB | [download](https://arescentral.duckdns.org/captcha-models/yolov5s.pt) |

Checksums: [SHA256SUMS.txt](https://arescentral.duckdns.org/captcha-models/SHA256SUMS.txt)

Put them in a `models/` folder next to `captcha_solver.py`:

```
captcha_solver.py
models/
  ├── recaptcha_classification_57k.onnx
  └── yolo12x.pt
```

Or point `YOLO_MODEL_PATH` at wherever you keep them.

## Install

Requires **Python 3.10+** and a Chrome/Chromium binary.

```bash
pip install -r requirements.txt
```

The three helper packages (`impulse`, `vision_ai_recaptcha_solver`,
`recaptcha_domain_replicator`) are **vendored in `vendor/`** — nothing to install for
them.

Point it at your browser if it is not auto-detected:

```bash
export SOLVER_CHROME=/usr/bin/google-chrome-stable
export SOLVER_DRIVER=          # empty = undetected-chromedriver downloads it
```

## Run

```bash
python captcha_solver.py
```

```
 * captcha solver listening on 127.0.0.1:5050
```

Then, from any client:

```bash
curl -s -X POST http://127.0.0.1:5050/solve \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://example.com/form"}'
```

It listens on loopback only — expose it behind a reverse proxy if you need remote access.

## Client example (Python)

```python
import requests

r = requests.post("http://127.0.0.1:5050/solve-auto", json={"url": url}, timeout=180)
token = r.json()["token"]

page.evaluate(
    """(t) => {
        const a = document.querySelector('[name="h-captcha-response"]');
        if (a) { a.value = t; a.dispatchEvent(new Event('change', {bubbles: true})); }
        const b = document.querySelector('[name="g-recaptcha-response"]');
        if (b) { b.value = t; b.dispatchEvent(new Event('change', {bubbles: true})); }
    }""",
    token,
)
```

## Client example (Node / Playwright)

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

## Configuration

All through environment variables — nothing hardcoded.

| Variable | Default | Meaning |
|---|---|---|
| `SOLVER_PORT` | `5050` | listening port |
| `SOLVER_CHROME` | auto-detect | path to the Chrome/Chromium binary |
| `SOLVER_DRIVER` | empty | path to chromedriver; empty lets undetected-chromedriver fetch it |
| `SOLVER_EXEC_TIMEOUT` | `120` | seconds allowed for one solve |
| `SOLVER_CLEANUP_TIMEOUT` | `15` | seconds allowed for teardown |
| `SOLVER_HEADLESS` | `true` on Linux | run the browser without a window |
| `SOLVER_API_KEY` | empty | if set, clients must send `X-API-Key` |
| `YOLO_MODEL_PATH` | `<repo>/models/yolo12x.pt` | detection model (any path) |
| `PROJECT_DIR` | current directory | working directory used by the vendor libraries (models are read from `<repo>/models/`) |
| `IMPULSE_SITE_PACKAGES` | — | extra site-packages folder for Impulse, if you install it instead of using `vendor/` |

On a machine without a display, run it under `xvfb-run` or keep `SOLVER_HEADLESS=true`.

## How it works

Each request spawns an isolated child process that opens the page in a real (stealth)
Chrome, finds the captcha widget, solves it and returns the token. Process isolation is
deliberate: a hung browser kills only its own job, never the service.

Safety built in:

- URL validation against `file://`, SSRF, private and internal addresses
- one solve at a time — returns `503` when busy instead of queueing silently
- separate execution and cleanup budgets, so teardown always gets time
- process-tree termination scoped to the job, never touching other Chrome instances
- tokens are never written to logs

More detail: [`docs/API.md`](docs/API.md).

## Limits and expectations

- **It is not 100% successful** — captchas change, and IP reputation matters a lot. A
  clean residential IP solves far more than a datacenter one.
- reCAPTCHA may still show an image challenge to the *page* after a correct token, if it
  already scored the session as suspicious.
- One solve takes seconds to a minute depending on the widget.
- These models are heavy: first run loads ~250 MB into RAM. Give it 2 GB+.

## License

MIT — see [`LICENSE`](LICENSE).

Vendored solver packages keep their own licenses — see `vendor/*/` inside the tree.
