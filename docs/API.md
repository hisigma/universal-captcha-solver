# HTTP API reference

Base URL in the examples: `http://127.0.0.1:5050` (the service binds to loopback by
default — put it behind a reverse proxy for remote use).

All bodies are JSON, `Content-Type: application/json`.

## Authentication

Optional. If `SOLVER_API_KEY` is set, every request must send the header:

```
X-API-Key: <your key>
```

Without the variable, the API is open. `/health` is always open.

## POST /solve

Solves an **hCaptcha** present on `url`.

```json
{ "url": "https://example.com/form" }
```

## POST /solve-auto

Detects which captcha the page has (hCaptcha, reCAPTCHA, ALTCHA) and routes it.

```json
{ "url": "https://example.com/form" }
```

## POST /solve-recaptcha

reCAPTCHA specific.

```json
{ "url": "https://example.com/form", "sitekey": "6Lc..." }
```

## POST /solve-vision

reCAPTCHA using the vision path (point-and-click on a trained YOLO model).

```json
{ "url": "https://example.com/form", "sitekey": "6Lc..." }
```

## POST /solve-altcha

Solves an ALTCHA proof-of-work challenge.

```json
{ "url": "https://example.com/form" }
```

## GET /health

No auth. Reports whether the service is up and whether the dependencies and the models
are present.

```json
{ "status": "ok", "dependencies": { "impulse": true, "vision": true, "altcha": true } }
```

`503` when a required dependency is missing or the worker is not ready.

## Success response

```json
{
  "token": "P1_eyJhbGciOi...",
  "status": "resolved",
  "elapsed_ms": 8231,
  "request_id": "2d9f4c1e-...",
  "captcha_type": "hcaptcha"
}
```

| Field | Meaning |
|---|---|
| `token` | the token to inject into the page |
| `status` | `resolved` on success |
| `elapsed_ms` | solve time in milliseconds |
| `request_id` | id for this attempt, also present in the logs |
| `captcha_type` | which captcha was handled (auto and vision routes) |

## Errors

| Code | When | Body |
|---|---|---|
| `400` | invalid URL, missing field, URL rejected by the SSRF guard | `{ "error": "..." }` |
| `401` | wrong or missing `X-API-Key` when a key is configured | `{ "error": "unauthorized" }` |
| `503` | another solve is already running, or a dependency is missing | `{ "error": "busy" }` |
| `504` | the solve exceeded `SOLVER_EXEC_TIMEOUT` | `{ "error": "timeout" }` |
| `500` | unexpected failure | `{ "error": "..." , "request_id": "..." }` |

## Injecting the token

The site reads one of these hidden fields. Fill the one that exists and fire a `change`
event so the framework notices:

| Captcha | Field |
|---|---|
| hCaptcha | `[name="h-captcha-response"]` |
| reCAPTCHA | `[name="g-recaptcha-response"]` |

Some sites also expose a JS callback (`window.hcaptcha.getResponse`,
`window.___grecaptcha_cfg`). Dispatching `change` covers the field path; if the site has a
callback, call it too.

## URL rules

Rejected on purpose:

- non `http(s)` schemes (`file://`, `data:`, `chrome://`)
- private, loopback, link-local, multicast and reserved IPs
- malformed URLs and extra unexpected body fields

The private-address rejection is intentional and has no switch — if you need to reach an internal address, expose it through a public hostname instead.

## Timeouts

`SOLVER_EXEC_TIMEOUT` (default 120 s) bounds the solve itself.
`SOLVER_CLEANUP_TIMEOUT` (default 15 s) bounds the teardown and runs on its own budget, so
cleanup still happens after a timeout.
