// language: JavaScript (Node 18+), file: cloudflare_service.cjs, target: Windows 10/11 + Edge/Chrome
// Cloudflare Managed Challenge solver worker exposed on 127.0.0.1:8155.
//
// How it works (the approach validated in the field):
//   1. launches a dedicated Edge/Chrome profile with CDP on 127.0.0.1:9222, window parked offscreen;
//   2. navigates to the target URL and detects the Cloudflare challenge (title / cf-mitigated / challenge DOM);
//   3. brings the window to (0,0) only for the click, performs a real Win32 click
//      (SetCursorPos + mouse_event through edge_win.ps1) on the Turnstile checkbox,
//      parks the window again and restores the previously focused window;
//   4. waits until the challenge clears, then returns the cookies (including cf_clearance) + User-Agent.
//
// Endpoints:
//   GET  /health  -> { ok, service, platform, browser, cdp, profile, port }
//   POST /solve   -> { url, timeout_ms? } -> { ok, status, captcha_type, solved, cookies, cf_clearance, ... }
//
// Env:
//   CLOUDFLARE_HOST          bind host (default 127.0.0.1)
//   CLOUDFLARE_PORT          listen port (default 8155)
//   CLOUDFLARE_EDGE          browser binary (auto-detected when empty)
//   CLOUDFLARE_PROFILE_DIR   persistent browser profile (default ./cloudflare_profile)
//   CLOUDFLARE_CDP_PORT      remote debugging port (default 9222)
//   CLOUDFLARE_WINDOW        window size "1366x900" (default)
//   CLOUDFLARE_OFFSCREEN_X   offscreen X (default -2400)
//   CLOUDFLARE_CLICK_POINTS  "x,y;x,y;..." screen points scanned for the checkbox
//   CLOUDFLARE_TIMEOUT_MS    default solve timeout (default 90000)
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { spawn, execFile } = require('node:child_process');
const { chromium } = require('playwright-core');

const PORT = Number(process.env.CLOUDFLARE_PORT || 8155);
const HOST = process.env.CLOUDFLARE_HOST || '127.0.0.1';
const CDP_PORT = Number(process.env.CLOUDFLARE_CDP_PORT || 9222);
const CDP_URL = 'http://127.0.0.1:' + CDP_PORT;
const PROFILE = path.resolve(process.env.CLOUDFLARE_PROFILE_DIR || path.join(__dirname, 'cloudflare_profile'));
const [WIN_W, WIN_H] = (process.env.CLOUDFLARE_WINDOW || '1366x900').toLowerCase().split('x').map((n) => parseInt(n, 10) || 0);
const OFF = { x: Number(process.env.CLOUDFLARE_OFFSCREEN_X || -2400), y: 0, w: WIN_W || 1366, h: WIN_H || 900 };
const CLICK_POINTS = String(process.env.CLOUDFLARE_CLICK_POINTS || '253,418;253,425;253,411;255,418;250,422')
  .split(';')
  .map((p) => p.split(',').map((n) => parseInt(n.trim(), 10)))
  .filter((p) => p.length === 2 && p.every(Number.isFinite));
const SOLVE_TIMEOUT_MS = Number(process.env.CLOUDFLARE_TIMEOUT_MS || 90000);
const WIN_PS1 = path.join(__dirname, 'edge_win.ps1');
const IS_WIN = process.platform === 'win32';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const BROWSER_CANDIDATES = [
  process.env.CLOUDFLARE_EDGE,
  'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
  'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
  'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
  'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
].filter(Boolean);
const BROWSER = BROWSER_CANDIDATES.find((p) => fs.existsSync(p)) || null;

let queue = Promise.resolve();
function enqueue(fn) { const run = queue.then(fn, fn); queue = run.catch(() => {}); return run; }

async function cdpJson(route) {
  try {
    const r = await fetch(CDP_URL + route, { signal: AbortSignal.timeout(2000) });
    return await r.json();
  } catch { return null; }
}
async function cdpAlive() { return !!(await cdpJson('/json/version')); }

function edgeWin(args) {
  return new Promise((resolve) => {
    if (!IS_WIN) { resolve('unsupported-platform'); return; }
    execFile('powershell', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', WIN_PS1, '-ProfileMatch', PROFILE, ...args], { timeout: 25000 }, (err, stdout) => {
      resolve(String(stdout || '').trim());
    });
  });
}

async function park() {
  await edgeWin(['-X', String(OFF.x), '-Y', String(OFF.y), '-W', String(OFF.w), '-H', String(OFF.h)]);
}
async function clickAt(x, y) {
  const saida = await edgeWin([
    '-X', String(OFF.x), '-Y', String(OFF.y), '-W', String(OFF.w), '-H', String(OFF.h),
    '-ClickX', String(x), '-ClickY', String(y),
  ]);
  if (saida && saida !== 'clicked') console.log(new Date().toISOString(), 'edge_win:', saida);
  return saida;
}

async function ensureBrowser() {
  if (await cdpAlive()) return;
  if (!IS_WIN) throw new Error('cloudflare worker requires Windows (real Win32 click); run it on a Windows box with a desktop session');
  if (!BROWSER) throw new Error('Edge/Chrome not found; set CLOUDFLARE_EDGE');
  fs.mkdirSync(PROFILE, { recursive: true });
  const prevFg = (await edgeWin(['-GetFg'])).trim();
  const args = [
    '--user-data-dir=' + PROFILE,
    '--no-first-run',
    '--no-default-browser-check',
    '--remote-debugging-port=' + CDP_PORT,
    '--remote-allow-origins=*',
    '--disable-backgrounding-occluded-windows',
    '--disable-renderer-backgrounding',
    '--disable-background-timer-throttling',
    '--disable-features=msEdgeStartupBoost',
    '--window-position=' + OFF.x + ',' + OFF.y,
    '--window-size=' + OFF.w + ',' + OFF.h,
    'about:blank',
  ];
  const child = spawn(BROWSER, args, { detached: true, stdio: 'ignore', windowsHide: false });
  child.unref();
  for (let i = 0; i < 45; i++) {
    await sleep(1000);
    if (await cdpAlive()) break;
  }
  if (!(await cdpAlive())) throw new Error('browser did not open CDP on ' + CDP_URL);
  // park offscreen and give focus back to whatever window was active before the launch
  await edgeWin(['-X', String(OFF.x), '-Y', String(OFF.y), '-W', String(OFF.w), '-H', String(OFF.h), '-RestoreFg', prevFg || '0']);
}

function isChallengeTitle(title) {
  return !title || /just a moment|um momento|un momento|un instant|verifica|checking your browser|verify you are human|security check|attention required/i.test(title);
}

async function challengeState(page) {
  try {
    const title = await page.title();
    if (isChallengeTitle(title)) return { challenge: true, title, reason: 'title' };
    const info = await page.evaluate(() => {
      const form = document.querySelector('#challenge-form, #challenge-stage, #cf-challenge-running, #challenge-running, #cf-challenge');
      const cfFrame = [...document.querySelectorAll('iframe')].some((f) => /challenges\.cloudflare\.com/i.test(f.src || ''));
      const text = (document.body?.innerText || '').slice(0, 3000);
      const verify = /checking your browser|verify you are human|verifying you are human|just a moment/i.test(text);
      return { form: !!form, cfFrame, verify };
    });
    return { challenge: info.form || info.cfFrame || info.verify, title, ...info };
  } catch {
    return { challenge: false, title: '' };
  }
}

async function collectResult(ctx, page, started, hadChallenge, clicks, finalState, requestedUrl) {
  const merged = new Map();
  for (const u of [requestedUrl, page.url()]) {
    for (const c of await ctx.cookies(u).catch(() => [])) merged.set(c.name + '|' + c.domain + '|' + c.path, c);
  }
  const cookies = [...merged.values()];
  const clearance = cookies.find((c) => c.name === 'cf_clearance') || null;
  const userAgent = await page.evaluate(() => navigator.userAgent).catch(() => '');
  const title = await page.title().catch(() => '');
  const out = {
    ok: true,
    status: 'resolved',
    captcha_type: 'cloudflare',
    challenge_detected: hadChallenge,
    solved: hadChallenge,
    title,
    url: page.url(),
    user_agent: userAgent,
    cf_clearance: clearance ? {
      name: clearance.name,
      value: clearance.value,
      domain: clearance.domain,
      path: clearance.path,
      expires: clearance.expires,
      httpOnly: clearance.httpOnly,
      secure: clearance.secure,
      sameSite: clearance.sameSite,
    } : null,
    cookies,
    clicks,
    elapsed_ms: Date.now() - started,
  };
  if (finalState && finalState.reason) out.detection = finalState.reason;
  return out;
}

async function solve(url, timeoutMs = SOLVE_TIMEOUT_MS) {
  const started = Date.now();
  const parsed = new URL(url);
  if (!/^https?:$/.test(parsed.protocol)) throw new Error('only http(s) urls are supported');
  const budget = Math.max(5000, Math.min(Number(timeoutMs) || SOLVE_TIMEOUT_MS, 180000));
  const deadline = started + budget;

  await ensureBrowser();
  const browser = await chromium.connectOverCDP(CDP_URL, { timeout: 10000 });
  const ctx = browser.contexts()[0];
  let focusCdp = null;
  try {
    let page = null;
    for (const p of ctx.pages()) {
      try { if (new URL(p.url()).host === parsed.host) { page = p; break; } } catch {}
    }
    if (!page) page = await ctx.newPage();
    try {
      focusCdp = await ctx.newCDPSession(page);
      await focusCdp.send('Emulation.setFocusEmulationEnabled', { enabled: true });
    } catch {}

    let hadChallenge = false;
    try {
      const resp = await page.goto(url, { waitUntil: 'domcontentloaded', timeout: Math.min(45000, Math.max(5000, deadline - Date.now())) });
      if (resp && String(resp.headers()['cf-mitigated'] || '').toLowerCase() === 'challenge') hadChallenge = true;
    } catch { /* a challenge page can abort the load; detection below decides */ }

    const maxClicks = CLICK_POINTS.length * 3;
    let clicks = 0;
    let state = { challenge: true, title: '' };
    while (Date.now() < deadline) {
      state = await challengeState(page);
      if (state.challenge) {
        hadChallenge = true;
        if (clicks < maxClicks && CLICK_POINTS.length) {
          const [x, y] = CLICK_POINTS[clicks % CLICK_POINTS.length];
          await clickAt(x, y);
          clicks++;
        }
        await sleep(1200 + Math.floor(Math.random() * 600));
        continue;
      }
      break;
    }
    await park();
    if (state.challenge) {
      return {
        ok: false,
        status: 'timeout',
        captcha_type: 'cloudflare',
        error: 'Cloudflare challenge was not solved in time',
        title: state.title || '',
        url: page.url(),
        clicks,
        elapsed_ms: Date.now() - started,
      };
    }
    await sleep(600);
    return await collectResult(ctx, page, started, hadChallenge, clicks, state, url);
  } finally {
    if (focusCdp) await focusCdp.detach().catch(() => {});
    await park();
    await browser.close().catch(() => {});
  }
}

function send(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': Buffer.byteLength(body) });
  res.end(body);
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > 16384) { reject(new Error('body too large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')); }
      catch { reject(new Error('invalid JSON')); }
    });
    req.on('error', reject);
  });
}

const server = http.createServer(async (req, res) => {
  try {
    const u = new URL(req.url, 'http://127.0.0.1');
    if (req.method === 'GET' && u.pathname === '/health') {
      return send(res, 200, {
        ok: true,
        service: 'cloudflare-solver',
        platform: process.platform,
        browser: BROWSER,
        cdp: await cdpAlive(),
        profile: PROFILE,
        port: PORT,
      });
    }
    if (req.method === 'POST' && u.pathname === '/solve') {
      let data;
      try { data = await readJson(req); } catch (e) { return send(res, 400, { ok: false, error: e.message }); }
      const url = data && typeof data.url === 'string' ? data.url : '';
      let parsed;
      try { parsed = new URL(url); } catch { return send(res, 400, { ok: false, error: 'informe uma URL http(s) valida em url' }); }
      if (!/^https?:$/.test(parsed.protocol)) return send(res, 400, { ok: false, error: 'somente http(s)' });
      console.log(new Date().toISOString(), 'solve', parsed.host + parsed.pathname);
      const out = await enqueue(() => solve(url, data.timeout_ms));
      console.log(new Date().toISOString(), 'done', out.ok, out.solved, out.clicks || 0, (out.elapsed_ms || 0) + 'ms');
      return send(res, out.ok ? 200 : (out.status === 'timeout' ? 504 : 500), out);
    }
    send(res, 404, { ok: false, error: 'not found' });
  } catch (e) {
    console.log(new Date().toISOString(), 'ERR', e.message);
    send(res, 500, { ok: false, error: e.message });
  }
});

server.listen(PORT, HOST, () => {
  console.log(`cloudflare_solver on http://${HOST}:${PORT} profile=${PROFILE} browser=${BROWSER || '(none)'}`);
  if (IS_WIN) setTimeout(() => { ensureBrowser().catch((e) => console.log('warm:', e.message)); }, 2000);
});
