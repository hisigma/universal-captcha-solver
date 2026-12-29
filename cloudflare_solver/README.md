# Cloudflare solver worker

Dedicated **Windows** worker that solves Cloudflare **Managed Challenge / Turnstile**
by driving a real Edge/Chrome window with a real Win32 click. The main Python service
proxies to it through `POST /solve-cloudflare` (set `CLOUDFLARE_SVC`).

The worker listens on `127.0.0.1:8155` and is independent: you can run it alone, keep it
running in the background, or expose it elsewhere and point the main service at it.

## Why a Windows worker?

Cloudflare scores the **IP reputation + browser fingerprint**. A datacenter/VPS IP loops
the challenge even with a real Chrome; a residential connection with a real desktop
browser and a real click (Win32 `SetCursorPos`/`mouse_event`, not synthetic JS events)
clears it and emits a fresh `cf_clearance` cookie. The browser window is launched offscreen
(`-2400,0`) and only moves to `(0,0)` for the click, then goes back and restores the
previously focused window — it does not stay in the foreground.

## Requirements

- Windows 10/11 with an interactive desktop session (not a service/session 0)
- Microsoft Edge or Google Chrome installed
- Node.js 18+
- A residential network for the best clearance rate

## Install and run

```bat
cd cloudflare_solver
npm install
node cloudflare_service.cjs
```

Output:

```
cloudflare_solver on http://127.0.0.1:8155 profile=...\cloudflare_profile browser=...\msedge.exe
```

Keep the terminal open (or install it as a startup task). The browser profile is stored
in `cloudflare_profile/` and persists cookies between solves.

## HTTP API

### GET /health

```json
{ "ok": true, "service": "cloudflare-solver", "platform": "win32", "browser": "C:\\...\\msedge.exe", "cdp": true, "profile": "...", "port": 8155 }
```

### POST /solve

```json
{ "url": "https://example.com/protected-page", "timeout_ms": 90000 }
```

`timeout_ms` is optional (default `CLOUDFLARE_TIMEOUT_MS`, max 180000).

Response (challenge present and solved):

```json
{
  "ok": true,
  "status": "resolved",
  "captcha_type": "cloudflare",
  "challenge_detected": true,
  "solved": true,
  "title": "Protected page",
  "url": "https://example.com/protected-page",
  "user_agent": "Mozilla/5.0 ...",
  "cf_clearance": {
    "name": "cf_clearance",
    "value": "...",
    "domain": ".example.com",
    "path": "/",
    "expires": 1830104715,
    "httpOnly": true,
    "secure": true,
    "sameSite": "None"
  },
  "cookies": [ ... ],
  "clicks": 2,
  "elapsed_ms": 14530
}
```

- `solved: false` (with `ok: true`) means the page opened without a Cloudflare challenge.
- `ok: false, status: "timeout"` (HTTP 504) means the challenge did not clear within the budget.

Send the returned `cookies` (or `cf_clearance`) and `user_agent` with your follow-up
requests. `cf_clearance` is bound to the exiting IP + User-Agent that generated it.

## curl

```bash
curl -s http://127.0.0.1:8155/health
curl -s -X POST http://127.0.0.1:8155/solve \
  -H "Content-Type: application/json" \
  -d "{\"url\":\"https://example.com/protected-page\"}"
```

## How it works

1. Launches Edge/Chrome with a dedicated profile (`--user-data-dir`) and CDP on
   `127.0.0.1:9222`, window parked offscreen at `(-2400,0)`.
2. Navigates to `url` and detects the Cloudflare challenge (challenge title, `cf-mitigated:
   challenge` response header, or `#challenge-form` / `challenges.cloudflare.com` frame).
3. For each click position in `CLOUDFLARE_CLICK_POINTS`, `edge_win.ps1` brings the window
   to `(0,0)`, verifies `GetForegroundWindow() == hwnd`, performs the real click, parks the
   window again and restores the previous foreground window.
4. Repeats until the challenge clears, then returns the cookies (`cf_clearance`), User-Agent,
   final URL and elapsed time.

## Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `CLOUDFLARE_HOST` | `127.0.0.1` | bind address |
| `CLOUDFLARE_PORT` | `8155` | listening port |
| `CLOUDFLARE_EDGE` | auto-detect | Edge/Chrome executable |
| `CLOUDFLARE_PROFILE_DIR` | `./cloudflare_profile` | persistent browser profile |
| `CLOUDFLARE_CDP_PORT` | `9222` | remote debugging port |
| `CLOUDFLARE_WINDOW` | `1366x900` | window size |
| `CLOUDFLARE_OFFSCREEN_X` | `-2400` | offscreen X position |
| `CLOUDFLARE_CLICK_POINTS` | `253,418;253,425;253,411;255,418;250,422` | `"x,y;x,y"` screen points scanned for the checkbox |
| `CLOUDFLARE_TIMEOUT_MS` | `90000` | default solve timeout |

The click coordinates assume a `1366x900` window placed at `(0,0)` during the click.
If your target renders the checkbox elsewhere, adjust `CLOUDFLARE_CLICK_POINTS` or
`CLOUDFLARE_WINDOW`.

## Notes

- The worker never stays in the foreground: the window lives offscreen and only briefly
  activates for a click, restoring focus right after.
- Run only **one** worker per CDP port / profile.
- The worker keeps the browser session open; if the browser dies it is relaunched on the
  next `/solve`.
- Cloudflare clearance depends on IP reputation. If everything loops, change the exiting
  connection (datacenter/VPS IPs are usually challenged indefinitely).
- Use a persistent profile that is **warmed** (has already passed a challenge or is logged
  in to the target site). Cloudflare may serve a brand-new profile an invisible managed
  challenge that does not show a checkbox; an established profile gets the interactive
  checkbox this worker clicks. The session lives in `cloudflare_profile/`, so it warms up
  after the first successful clearance.
- Fully automatic: the worker clicks the checkbox by itself through Win32; no human mouse
  input is needed. Keep the machine unlocked with an interactive desktop session.
