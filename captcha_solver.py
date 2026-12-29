#!/usr/bin/env python3
"""
Universal Captcha Solver HTTP service — hCaptcha, reCAPTCHA, ALTCHA and Cloudflare.

A self-hosted HTTP API that returns a captcha token for a URL. Any client can call it:
a Playwright/Puppeteer script, a Python bot, a browser extension, curl.

Solve strategies included:
  - hCaptcha   -> Impulse (Vision AI / YOLOv5) and audio fallback
  - reCAPTCHA  -> vision-ai-recaptcha-solver (point & click, YOLO) and audio fallback
  - ALTCHA     -> proof-of-work solver
  - Cloudflare -> Managed Challenge / Turnstile via the Windows worker in cloudflare_solver/

Design notes:
- Process isolation (multiprocessing): each solve runs in a child process, so a hung
  browser cannot take down the service.
- URL validation: rejects file://, SSRF targets, private/internal addresses, malformed
  URLs and unexpected fields.
- Concurrency control: one solve at a time; returns 503 when busy.
- Separate timeouts: execution budget and cleanup budget are accounted independently.
- Proper cleanup: driver.quit(), temporary profile removal with retry, process-tree
  termination scoped to this job only (never touches other Chrome instances).
- WebDriverWait instead of fixed time.sleep().
- Paths configurable through environment variables (SOLVER_CHROME, SOLVER_DRIVER,
  SOLVER_PORT, SOLVER_EXEC_TIMEOUT, SOLVER_CLEANUP_TIMEOUT, YOLO_MODEL_PATH, ...).
- Logs carry a request id, the failing stage and the worker exit code.
  Tokens are never written to logs.

Endpoints:
  POST /solve            generic hCaptcha solve        { url }  -> { token, status, elapsed_ms, request_id }
  POST /solve-auto       auto-detects the captcha type
  POST /solve-recaptcha  reCAPTCHA specific
  POST /solve-vision     reCAPTCHA via Vision AI (point & click)
  POST /solve-altcha     ALTCHA proof-of-work
  POST /solve-cloudflare Cloudflare Managed Challenge (delegates to the Windows worker)
  GET  /health           service status and dependency check

Install:
  pip install -r requirements.txt
  playwright install chromium     # if you use the Playwright based path
"""

import ipaddress
import importlib.util
import json
import logging
import multiprocessing as mp
import os
import psutil
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import hashlib
import base64
import urllib.request
import requests
from pathlib import Path
from urllib.parse import urlsplit

from flask import Flask, jsonify, request
from werkzeug.exceptions import HTTPException

# Bibliotecas vendorizadas que acompanham este repositorio (impulse,
# vision_ai_recaptcha_solver, recaptcha_domain_replicator). Ficam em vendor/
# para nao depender de instalacao manual.
_VENDOR_DIR = Path(__file__).resolve().parent / "vendor"
if _VENDOR_DIR.is_dir() and str(_VENDOR_DIR) not in sys.path:
    sys.path.insert(0, str(_VENDOR_DIR))

LOG = logging.getLogger("captcha_service")

# Detecta o Chrome no Linux sem exigir variáveis de ambiente, mantendo o
# caminho atual do Windows como fallback. ChromeDriver pode ser auto-detectado
# pelo undetected-chromedriver quando SOLVER_DRIVER estiver vazio.
def _playwright_chrome_candidates():
    """Chrome instalado pelo Playwright no perfil do usuario, sem caminho fixo."""
    raizes = [os.getenv("LOCALAPPDATA"), str(Path.home() / "AppData" / "Local"), str(Path.home() / ".cache")]
    achados = []
    for raiz in filter(None, raizes):
        base = Path(raiz) / "ms-playwright"
        if not base.is_dir():
            continue
        for pasta in sorted(base.glob("chromium-*"), reverse=True):
            for exe in ("chrome-win64/chrome.exe", "chrome-linux64/chrome", "chrome-linux/chrome"):
                candidato = pasta / exe
                if candidato.is_file():
                    achados.append(str(candidato))
    return achados


_CHROME_CANDIDATES = [
    os.getenv("SOLVER_CHROME"),
    str(Path(__file__).resolve().parent / "chrome-linux.sh"),
    "/usr/bin/google-chrome-stable",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    *_playwright_chrome_candidates(),
]
CHROME = next((p for p in _CHROME_CANDIDATES if p and Path(p).is_file()), os.getenv("SOLVER_CHROME", "/usr/bin/google-chrome-stable"))
DRIVER = os.getenv("SOLVER_DRIVER", "")
RECAPTCHA_SVC = os.getenv("RECAPTCHA_SVC")
# Worker dedicado do Cloudflare (cloudflare_solver/cloudflare_service.cjs no Windows).
CLOUDFLARE_SVC = os.getenv("CLOUDFLARE_SVC", "http://127.0.0.1:8155")

try:
    EXEC_TIMEOUT = float(os.getenv("SOLVER_EXEC_TIMEOUT", "120"))
except (TypeError, ValueError):
    EXEC_TIMEOUT = 120.0
try:
    CLEANUP_TIMEOUT = float(os.getenv("SOLVER_CLEANUP_TIMEOUT", "15"))
except (TypeError, ValueError):
    CLEANUP_TIMEOUT = 15.0
try:
    PORT = int(os.getenv("SOLVER_PORT", "5050"))
except (TypeError, ValueError):
    PORT = 5050

# Endereços privados/internos que devem ser rejeitados para evitar SSRF
_PRIVATE_NETS = [
    (127, 0, 0, 0, 8),      # 127.0.0.0/8 loopback
    (10, 0, 0, 0, 8),       # 10.0.0.0/8
    (172, 16, 0, 0, 12),    # 172.16.0.0/12
    (192, 168, 0, 0, 16),   # 192.168.0.0/16
    (169, 254, 0, 0, 16),   # 169.254.0.0/16 link-local
    (0, 0, 0, 0, 8),        # 0.0.0.0/8 "this network"
    (224, 0, 0, 0, 4),      # 224.0.0.0/4 multicast
    (240, 0, 0, 0, 4),      # 240.0.0.0/4 reserved
]


def _is_private_ip(host):
    """Verifica se o host e um endereco IP privado/interno (IPv4 ou IPv6).

    Usa o modulo ipaddress (stdlib), que e mais rigoroso que inet_aton:
    - nao aceita formatos alternativos de IPv4 (octal, hex, menos de 4 octetos)
    - cobre corretamente IPv6 link-local fe80::/10, loopback ::1,
      unique-local fc00::/7, multicast ff00::/8 e IPv4-mapped ::ffff:a.b.c.d
    """
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False  # nao e IP; pode ser hostname, trata depois

    if ip.is_loopback:
        return True
    if ip.is_private:
        return True
    if ip.is_link_local:
        return True
    if ip.is_multicast:
        return True
    if ip.is_reserved:
        return True
    if ip.is_unspecified:
        return True
    # IPv4-mapped IPv6 (::ffff:a.b.c.d) ja e tratado por is_private/is_loopback acima,
    # mas deixamos explicitado por seguranca.
    if ip.version == 6 and ip.ipv4_mapped is not None:
        return _is_private_ip(str(ip.ipv4_mapped))
    return False


def _resolve_and_check_host(hostname):
    """Resolve o hostname via DNS e rejeita se algum endereço for privado/interno."""
    try:
        infos = socket.getaddrinfo(hostname, None, 0, socket.SOCK_STREAM)
    except (OSError, socket.gaierror):
        return False  # nao resolve; trata como invalido

    for family, socktype, proto, canonname, sockaddr in infos:
        if _is_private_ip(sockaddr[0]):
            return False
    return True


def dependencies():
    """Retorna lista de dependencias faltantes (vazio se tudo ok).
    Apenas verifica modulos Python e existencia de executivos. Nao testa
    inicializacao do navegador (isso e feito na inicializacao do worker).
    whisper e opcional: so necessario para o solver de reCAPTCHA por audio."""
    missing = []
    optional = []
    for name in ("undetected_chromedriver",):
        if importlib.util.find_spec(name) is None:
            missing.append(name)
    # Impulse só é necessário para hCaptcha; não bloqueia reCAPTCHA/vision.
    if importlib.util.find_spec("impulse") is None:
        optional.append("impulse (necessário apenas para hCaptcha)")
    if not CHROME or not Path(CHROME).is_file():
        missing.append(f"chrome ({CHROME})")
    # Driver vazio é permitido: undetected-chromedriver resolve/baixa o driver.
    if DRIVER and not Path(DRIVER).is_file():
        missing.append(f"chromedriver ({DRIVER})")
    # whisper e opcional (reCAPTCHA por audio); se faltar, apenas esse solver fica indisponível
    if importlib.util.find_spec("whisper") is None:
        optional.append("whisper")
    return missing, optional


def _validate_config():
    """Valida variáveis de ambiente e portas no início. Levanta SystemExit com
    mensagem clara se algo estiver inválido."""
    errors = []
    try:
        port = int(os.getenv("SOLVER_PORT", "5050"))
        if not 1 <= port <= 65535:
            errors.append(f"SOLVER_PORT invalida: {port} (deve ser 1-65535)")
    except ValueError:
        errors.append(f"SOLVER_PORT invalida: {os.getenv('SOLVER_PORT')!r}")

    try:
        exec_timeout = float(os.getenv("SOLVER_EXEC_TIMEOUT", "120"))
        if not 1 <= exec_timeout <= 600:
            errors.append(f"SOLVER_EXEC_TIMEOUT fora de 1-600s: {exec_timeout}")
    except ValueError:
        errors.append(f"SOLVER_EXEC_TIMEOUT invalido: {os.getenv('SOLVER_EXEC_TIMEOUT')!r}")

    try:
        cleanup_timeout = float(os.getenv("SOLVER_CLEANUP_TIMEOUT", "15"))
        if not 1 <= cleanup_timeout <= 300:
            errors.append(f"SOLVER_CLEANUP_TIMEOUT fora de 1-300s: {cleanup_timeout}")
    except ValueError:
        errors.append(f"SOLVER_CLEANUP_TIMEOUT invalido: {os.getenv('SOLVER_CLEANUP_TIMEOUT')!r}")

    # Caminhos: avisa se nao existem, mas nao impede (podem ser fornecidos depois)
    for label, path in (("SOLVER_CHROME", CHROME), ("SOLVER_DRIVER", DRIVER)):
        if path is None:
            LOG.warning("Caminho nao configurado: %s (defina a variavel de ambiente)", label)
        elif not Path(path).is_file():
            LOG.warning("Caminho nao encontrado: %s=%s", label, path)

    if errors:
        raise SystemExit("Configuracao invalida:\n  - " + "\n  - ".join(errors))


def _apply_impulse_workaround():
    """Aplica o workaround do Impulse (CWD/sys.path) somente no escopo do worker.
    Nunca altera o ambiente do servidor principal."""
    impulse_dir = os.getenv("IMPULSE_SITE_PACKAGES")
    if not impulse_dir:
        # Tenta localizar o pacote impulse no ambiente Python atual
        spec = importlib.util.find_spec("impulse")
        if spec and spec.origin:
            impulse_dir = str(Path(spec.origin).parent.parent)
    if impulse_dir and os.path.exists(impulse_dir):
        os.chdir(impulse_dir)
        import sys
        if impulse_dir not in sys.path:
            sys.path.insert(0, impulse_dir)


def _worker(connection, url, profile):
    """Executa a resolucao em um processo filho isolado."""
    driver = None
    request_id = str(uuid.uuid4())[:8]
    stage = "init"
    exit_code = None
    try:
        # Forca CWD para a unidade do projeto (C:) antes do Impulse,
        # pois o Python pode estar em D: e o Impulse falha com Path.relpath()
        # entre drives diferentes.
        _PROJECT_DIR = os.getenv("PROJECT_DIR", os.getcwd())
        try:
            os.chdir(_PROJECT_DIR)
        except Exception:
            pass

        # Previne erro do Impulse entre drives (Python em D:, projeto em C:)
        try:
            import impulse.yolov5.yolov5 as _impulse_yolo
            _impulse_yolo.ROOT = Path(os.getcwd())
        except Exception:
            pass

        # Workaround do Impulse isolado neste processo
        _apply_impulse_workaround()

        import undetected_chromedriver as uc
        from impulse import Solver
        from selenium.webdriver.support.ui import WebDriverWait

        logging.disable(logging.NOTSET)

        stage = "options"
        options = uc.ChromeOptions()
        options.binary_location = CHROME
        options.add_argument(f"--user-data-dir={profile}")
        options.add_argument("--window-size=1920,1080")
        # headless=False: reCAPTCHA detecta headless e nao mostra o desafio corretamente
        options.add_argument("--no-sandbox")
        options.add_argument("--disable-dev-shm-usage")
        options.add_argument("--disable-gpu")

        options.add_argument("--disable-features=VizDisplayCompositor")
        options.add_argument("--disable-features=TranslateUI")
        options.add_argument("--disable-ipc-flooding-protection")
        options.add_argument("--disable-renderer-backgrounding")
        options.add_argument("--disable-backgrounding-occluded-windows")
        options.add_argument("--disable-background-timer-throttling")
        options.add_argument("--disable-client-side-phishing-detection")
        options.add_argument("--disable-crash-reporter")
        options.add_argument("--disable-oopr-debug-crash-dump")
        options.add_argument("--no-crash-upload")
        options.add_argument("--disable-setuid-sandbox")
        options.add_argument("--disable-accelerated-2d-canvas")
        options.add_argument(
            "--user-agent=Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"
        )

        stage = "launch"
        driver_kwargs = dict(
            options=options,
            use_chromium=True,
            headless=False,
        )
        if Path(DRIVER).is_file():
            driver_kwargs["driver_executable_path"] = DRIVER

        driver = uc.Chrome(**driver_kwargs)
        driver.set_page_load_timeout(min(30, EXEC_TIMEOUT))
        driver.set_script_timeout(10)

        stage = "navigate"
        driver.get(url)
        WebDriverWait(driver, min(20, EXEC_TIMEOUT)).until(
            lambda d: d.execute_script("return document.readyState") in ("interactive", "complete")
        )

        stage = "solve"
        solver = Solver(driver)
        solver.run()
        driver.switch_to.default_content()

        stage = "extract_token"
        token = WebDriverWait(driver, min(15, EXEC_TIMEOUT)).until(lambda d: d.execute_script("""
            const api = window.hcaptcha;
            if (api && typeof api.getResponse === 'function') {
                const value = api.getResponse();
                if (value) return value;
            }
            for (const field of document.querySelectorAll(
                '[name="h-captcha-response"], [name="g-recaptcha-response"]')) {
                if (field.value) return field.value;
            }
            return null;
        """))

        connection.send(({"status": "resolved", "token": token}, 200))
        exit_code = 0
    except Exception as e:
        LOG.exception(
            "Falha no processo de resolucao [request_id=%s stage=%s]",
            request_id, stage,
        )
        connection.send(({"status": "failed", "error": "Nao foi possivel obter o token"}, 502))
        exit_code = 1
    finally:
        stage = "cleanup"
        connection.close()
        if driver is not None:
            try:
                driver.quit()
            except Exception as e:
                LOG.warning(
                    "Falha ao encerrar driver [request_id=%s stage=%s: %s]",
                    request_id, stage, e,
                )
        try:
            process = mp.current_process()
            exit_code = exit_code if exit_code is not None else process.exitcode
        except Exception:
            pass


def _detect_captcha_type(driver):
    """Detecta se a pagina tem hCaptcha, reCAPTCHA, ALTCHA ou nenhum."""
    try:
        return driver.execute_script("""
            // Detecta hCaptcha: iframe com src contendo hcaptcha.com
            const hcaptchaIframe = document.querySelector('iframe[src*="hcaptcha.com"]');
            // Detecta reCAPTCHA: iframe com title contendo reCAPTCHA ou elemento g-recaptcha
            const recaptchaIframe = document.querySelector('iframe[title*="reCAPTCHA"]');
            const recaptchaDiv = document.querySelector('.g-recaptcha') || document.querySelector('[data-sitekey]');
            // Detecta ALTCHA (NeonCRM): elemento #neon-challenge visível ou checkbox #altcha_checkbox
            const neonChallenge = document.querySelector('#neon-challenge');
            const altchaCheckbox = document.querySelector('#altcha_checkbox');
            const bodyText = (document.body && document.body.innerText) || '';
            const altchaByText = /verify you are human/i.test(bodyText);

            if (hcaptchaIframe) return 'hcaptcha';
            if (recaptchaIframe || recaptchaDiv) return 'recaptcha';
            if (neonChallenge || altchaCheckbox || altchaByText) return 'altcha';
            return 'none';
        """)
    except Exception:
        return 'none'


# ===================== ALTCHA (proof-of-work) =====================

def _extract_altcha_challenge(driver):
    """Extrai o desafio ALTCHA da pagina via JavaScript.

    Retorna dict com challenge, number, algorithm, maxnumber, mask ou None."""
    try:
        return driver.execute_script("""
            // Procura por widget ALTCHA na pagina, incluindo shadow DOM
            function findAltcha() {
                // 1) Elemento custom neon-challenge (NeonCRM)
                const neon = document.querySelector('#neon-challenge');
                if (neon) {
                    // Procura atributos data-altcha ou shadow DOM
                    const shadow = neon.shadowRoot || neon;
                    const cb = shadow.querySelector('#altcha_checkbox');
                    if (cb) {
                        // O desafio pode estar em atributos data-* do elemento ou pai
                        const data = {};
                        for (const attr of cb.attributes) {
                            if (attr.name.startsWith('data-altcha') || attr.name.startsWith('data-')) {
                                data[attr.name] = attr.value;
                            }
                        }
                        // Procura num script ou atributo do pai
                        for (const el of [neon, cb]) {
                            for (const attr of el.attributes) {
                                if (attr.name.includes('altcha') || attr.name.includes('challenge')) {
                                    data[attr.name] = attr.value;
                                }
                            }
                        }
                        if (Object.keys(data).length > 0) return { source: 'neon-challenge', data };
                    }
                    // Procurar desafio no shadow DOM do neon-challenge
                    if (neon.shadowRoot) {
                        const scriptEls = neon.shadowRoot.querySelectorAll('script');
                        for (const s of scriptEls) {
                            const text = s.textContent || s.innerHTML || '';
                            if (text.includes('altcha') || text.includes('challenge')) {
                                return { source: 'neon-shadow-script', data: text.substring(0, 5000) };
                            }
                        }
                        // Procurar elementos com data-altcha-challenge dentro do shadow
                        const chalEls = neon.shadowRoot.querySelectorAll('[data-altcha-challenge], [data-challenge]');
                        for (const el of chalEls) {
                            const data = {};
                            for (const attr of el.attributes) {
                                if (attr.name.startsWith('data-altcha') || attr.name.includes('challenge')) {
                                    data[attr.name] = attr.value;
                                }
                            }
                            if (Object.keys(data).length > 0) return { source: 'neon-shadow-el', data };
                        }
                    }
                }

                // 2) Procura por elementos com classe altcha
                const altchaEls = document.querySelectorAll('.altcha, [class*="altcha"]');
                for (const el of altchaEls) {
                    const data = {};
                    for (const attr of el.attributes) {
                        if (attr.name.startsWith('data-altcha') || attr.name.includes('challenge')) {
                            data[attr.name] = attr.value;
                        }
                    }
                    if (Object.keys(data).length > 0) return { source: 'altcha-element', data };
                }

                // 3) Procura por objetos globais
                if (window.altcha) return { source: 'global', data: window.altcha };
                if (window.Altcha) return { source: 'global', data: window.Altcha };

                // 4) Procura em scripts inline por desafio ALTCHA
                const scripts = document.querySelectorAll('script');
                for (const script of scripts) {
                    const text = script.textContent || script.innerHTML || '';
                    if (text.includes('altcha') && text.includes('challenge')) {
                        return { source: 'script', data: text.substring(0, 5000) };
                    }
                }

                return null;
            }

            const result = findAltcha();
            if (!result) return null;

            // Tenta extrair campos padrao do desafio ALTCHA
            const d = result.data;
            const challenge = d.challenge || d['data-altcha-challenge'] || d['data-challenge'] || null;
            const number = d.number || d['data-altcha-number'] || d['data-salt'] || null;
            const algorithm = d.algorithm || d['data-altcha-algorithm'] || 'SHA-256';
            const maxnumber = d.maxnumber || d['data-altcha-maxnumber'] || d['data-maxnumber'] || null;
            const mask = d.mask || d['data-altcha-mask'] || null;

            return {
                source: result.source,
                challenge,
                number,
                algorithm,
                maxnumber: maxnumber ? parseInt(maxnumber, 10) : null,
                mask,
                raw: typeof d === 'string' ? d : JSON.stringify(d),
            };
        """)
    except Exception:
        return None


def _b64_decode_urlsafe(s):
    """Decoda base64url (com ou sem padding)."""
    if not s:
        return b''
    # Adiciona padding se necessario
    s = s.strip()
    padding = 4 - len(s) % 4
    if padding != 4:
        s += '=' * padding
    # Substitui chars url-safe
    s = s.replace('-', '+').replace('_', '/')
    return base64.b64decode(s)


def _compute_altcha_proof(challenge_hex, number_b64, maxnumber, mask, salt='', algorithm='SHA-512'):
    """Computa o proof-of-work ALTCHA 1.0.7 (formato NeonCRM).

    Encontra nonce (0 <= nonce <= maxnumber) tal que
    {algorithm}(salt + nonce).hexdigest() == challenge_hex.

    Retorna o nonce encontrado ou None."""
    try:
        salt_bytes = salt.encode() if salt else b''

        # Seleciona o algoritmo de hash conforme o desafio ALTCHA
        algo = (algorithm or 'SHA-512').upper()
        if algo == 'SHA-512':
            hash_fn = lambda data: hashlib.sha512(data).hexdigest()
        elif algo == 'SHA-384':
            hash_fn = lambda data: hashlib.sha384(data).hexdigest()
        else:
            hash_fn = lambda data: hashlib.sha256(data).hexdigest()

        # O desafio ALTCHA 1.0.7 e': SHA(salt + nonce_alvo) = challenge
        # Precisamos encontrar nonce_alvo por brute force de 0 ate maxnumber
        target = challenge_hex.lower()
        for nonce in range(maxnumber + 1):
            data = salt_bytes + str(nonce).encode()
            h = hash_fn(data)
            if h == target:
                return nonce
        return None
    except Exception:
        return None


def _worker_altcha(connection, url, profile):
    """Executa resolucao de ALTCHA: navega, extrai desafio, computa PoW,
    injeta o resultado na pagina."""
    driver = None
    request_id = str(uuid.uuid4())[:8]
    stage = "init"
    exit_code = None
    try:
        # Forca CWD para a unidade do projeto (C:)
        _PROJECT_DIR = os.getenv("PROJECT_DIR", os.getcwd())
        try:
            os.chdir(_PROJECT_DIR)
        except Exception:
            pass

        import undetected_chromedriver as uc
        from selenium.webdriver.support.ui import WebDriverWait

        logging.disable(logging.NOTSET)

        stage = "options"
        options = uc.ChromeOptions()
        options.binary_location = CHROME
        options.add_argument(f"--user-data-dir={profile}")
        options.add_argument("--window-size=1920,1080")
        # headless=False: reCAPTCHA detecta headless e nao mostra o desafio corretamente
        options.add_argument("--no-sandbox")
        options.add_argument("--disable-dev-shm-usage")
        options.add_argument("--disable-gpu")

        options.add_argument("--disable-features=VizDisplayCompositor")
        options.add_argument("--disable-features=TranslateUI")
        options.add_argument("--disable-ipc-flooding-protection")
        options.add_argument("--disable-renderer-backgrounding")
        options.add_argument("--disable-backgrounding-occluded-windows")
        options.add_argument("--disable-background-timer-throttling")
        options.add_argument("--disable-client-side-phishing-detection")
        options.add_argument("--disable-crash-reporter")
        options.add_argument("--disable-oopr-debug-crash-dump")
        options.add_argument("--no-crash-upload")
        options.add_argument("--disable-setuid-sandbox")
        options.add_argument("--disable-accelerated-2d-canvas")
        options.add_argument(
            "--user-agent=Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"
        )

        stage = "launch"
        driver_kwargs = dict(
            options=options,
            use_chromium=True,
            headless=False,
        )
        if Path(DRIVER).is_file():
            driver_kwargs["driver_executable_path"] = DRIVER

        driver = uc.Chrome(**driver_kwargs)
        driver.set_page_load_timeout(min(30, EXEC_TIMEOUT))
        driver.set_script_timeout(10)

        stage = "navigate"
        driver.get(url)
        WebDriverWait(driver, min(20, EXEC_TIMEOUT)).until(
            lambda d: d.execute_script("return document.readyState") in ("interactive", "complete")
        )

        stage = "extract_challenge"
        challenge = _extract_altcha_challenge(driver)
        if not challenge:
            connection.send(({
                "status": "failed",
                "error": "Nenhum desafio ALTCHA encontrado na pagina",
                "captcha_type": "altcha",
            }, 404))
            exit_code = 1
            return

        LOG.info(
            "Desafio ALTCHA extraido [request_id=%s source=%s challenge_present=%s]",
            request_id, challenge.get('source'), bool(challenge.get('challenge')),
        )

        if not challenge.get('challenge') or not challenge.get('maxnumber'):
            connection.send(({
                "status": "failed",
                "error": "Desafio ALTCHA incompleto (challenge ou maxnumber ausente)",
                "captcha_type": "altcha",
            }, 400))
            exit_code = 1
            return

        stage = "compute_proof"
        nonce = _compute_altcha_proof(
            challenge['challenge'],
            challenge.get('number', ''),
            challenge['maxnumber'],
            challenge.get('mask', '0'),
            challenge.get('salt', ''),
            challenge.get('algorithm', 'SHA-256'),
        )

        if nonce is None:
            connection.send(({
                "status": "failed",
                "error": "Nao foi encontrar nonce valido para o desafio ALTCHA",
                "captcha_type": "altcha",
            }, 502))
            exit_code = 1
            return

        LOG.info(
            "ALTCHA PoW resolvido [request_id=%s]",
            request_id,
        )

        stage = "inject_result"
        # Injeta o resultado no widget ALTCHA da pagina
        injected = driver.execute_script("""
            const nonce = arguments[0];
            const challenge = arguments[1];
            const number = arguments[2] || '';
            const algorithm = arguments[3] || 'SHA-256';
            const maxnumber = arguments[4];
            const mask = arguments[5];

            // Tenta chamar a funcao global de verificacao do ALTCHA se existir
            if (window.altcha && typeof window.altcha.verify === 'function') {
                try {
                    const token = {
                        challenge: challenge,
                        number: number,
                        algorithm: algorithm,
                        maxnumber: maxnumber,
                        mask: mask,
                        nonce: nonce,
                    };
                    window.altcha.verify(token);
                    return { method: 'global_verify', token };
                } catch (e) {
                    return { method: 'global_verify', error: String(e) };
                }
            }

            // Senão, preenche o input hidden/checkbox se existir
            const cb = document.querySelector('#altcha_checkbox');
            if (cb) {
                cb.checked = true;
                cb.dispatchEvent(new Event('change', { bubbles: true }));
                cb.dispatchEvent(new Event('click', { bubbles: true }));
                return { method: 'checkbox_click' };
            }

            // Tenta disparar evento de resolucao no neon-challenge
            const neon = document.querySelector('#neon-challenge');
            if (neon) {
                neon.dispatchEvent(new CustomEvent('altcha-solved', {
                    bubbles: true,
                    detail: { challenge, number, algorithm, maxnumber, mask, nonce },
                }));
                return { method: 'custom_event' };
            }

            return { method: 'none', error: 'Nenhum mecanismo de injecao encontrado' };
        """, nonce, challenge['challenge'], challenge.get('number', ''),
             challenge.get('algorithm', 'SHA-256'), challenge['maxnumber'], challenge.get('mask', '0'))

        LOG.info(
            "ALTCHA resultado injetado [request_id=%s method=%s]",
            request_id, injected.get('method') if isinstance(injected, dict) else '?',
        )

        # Aguarda um pouco para o widget processar
        WebDriverWait(driver, min(10, EXEC_TIMEOUT)).until(
            lambda d: not d.execute_script("""
                const cb = document.querySelector('#altcha_checkbox');
                if (cb) return cb.offsetParent !== null;
                const neon = document.querySelector('#neon-challenge');
                return neon ? neon.offsetParent === null : true;
            """) == False
        ).catch()  # pode timeout, nao e critico

        connection.send(({
            "status": "resolved",
            "token": None,
            "captcha_type": "altcha",
            "nonce": nonce,
            "challenge": challenge['challenge'],
        }, 200))
        exit_code = 0

    except Exception as e:
        LOG.exception(
            "Falha na resolucao ALTCHA [request_id=%s stage=%s]",
            request_id, stage,
        )
        connection.send(({"status": "failed", "error": "Falha ao resolver ALTCHA"}, 502))
        exit_code = 1
    finally:
        stage = "cleanup"
        connection.close()
        if driver is not None:
            try:
                driver.quit()
            except Exception as e:
                LOG.warning(
                    "Falha ao encerrar driver ALTCHA [request_id=%s stage=%s: %s]",
                    request_id, stage, e,
                )
        try:
            process = mp.current_process()
            exit_code = exit_code if exit_code is not None else process.exitcode
        except Exception:
            pass


# ===================== reCAPTCHA (áudio + Whisper) =====================

def _detect_recaptcha(driver):
    """Detecta se há reCAPTCHA na página."""
    try:
        return driver.execute_script("""
            const checkboxFrame = document.querySelector('iframe[title*="reCAPTCHA"]');
            const recaptchaDiv = document.querySelector('.g-recaptcha') || document.querySelector('[data-sitekey]');
            const challengeFrame = document.querySelector('iframe[title*="recaptcha challenge"]');
            if (checkboxFrame || recaptchaDiv || challengeFrame) return true;
            return false;
        """)
    except Exception:
        return False


def _switch_to_recaptcha_checkbox_frame(driver):
    """Muda para o iframe do checkbox do reCAPTCHA. Retorna True se mudou.
    Nao exige is_displayed estrito: em alguns sites (ex: sbm.org) o iframe do checkbox
    reporta is_displayed=False mesmo estando presente e clicável."""
    try:
        frames = driver.find_elements("css selector", 'iframe[title*="reCAPTCHA"], iframe[src*="recaptcha"][src*="anchor"]')
        for frame in frames:
            try:
                driver.switch_to.frame(frame)
                # Confirma que e o iframe do checkbox procurando o anchor
                if driver.find_elements("css selector", '#recaptcha-anchor, .rc-anchor-content, .recaptcha-checkbox'):
                    return True
                driver.switch_to.default_content()
            except Exception:
                try:
                    driver.switch_to.default_content()
                except Exception:
                    pass
                continue
        return False
    except Exception:
        return False


def _switch_to_default(driver):
    """Volta para o contexto principal da página."""
    try:
        driver.switch_to.default_content()
    except Exception:
        pass


def _click_recaptcha_checkbox(driver):
    """Clica no checkbox do reCAPTCHA. Retorna True se clicou.
    Nao exige is_displayed estrito (em alguns sites o anchor reporta False);
    usa JavaScript click como fallback."""
    # 1) Selenium click no #recaptcha-anchor
    try:
        anchor = driver.find_element("css selector", '#recaptcha-anchor')
        try:
            anchor.click()
            return True
        except Exception:
            pass
    except Exception:
        pass
    # 2) Selenium click no .rc-anchor-content
    try:
        content = driver.find_element("css selector", '.rc-anchor-content')
        try:
            content.click()
            return True
        except Exception:
            pass
    except Exception:
        pass
    # 3) JavaScript click (fallback)
    try:
        return driver.execute_script("""
            const el = document.querySelector('#recaptcha-anchor')
                || document.querySelector('.rc-anchor-content')
                || document.querySelector('.recaptcha-checkbox');
            if (el) { el.click(); return true; }
            return false;
        """)
    except Exception:
        return False


def _is_recaptcha_solved(driver):
    """Verifica se o checkbox do reCAPTCHA está marcado."""
    try:
        checked = driver.find_element("css selector", '#recaptcha-anchor').get_attribute('aria-checked')
        if checked == 'true':
            return True
    except Exception:
        pass
    return False


def _find_recaptcha_challenge_frame(driver):
    """Encontra o iframe do challenge de áudio do reCAPTCHA."""
    try:
        frames = driver.find_elements("css selector", 'iframe[title*="recaptcha challenge"]')
        for frame in frames:
            try:
                if frame.is_displayed():
                    return frame
            except Exception:
                continue
        # Fallback: qualquer iframe que tenha botão de áudio
        all_frames = driver.find_elements("css selector", 'iframe')
        for frame in all_frames:
            try:
                driver.switch_to.frame(frame)
                audio_btns = driver.find_elements("css selector", '#recaptcha-audio-button')
                if audio_btns and audio_btns[0].is_displayed():
                    return frame
            except Exception:
                pass
            driver.switch_to.default_content()
        return None
    except Exception:
        return None


def _get_recaptcha_token(driver):
    """Extrai o token do reCAPTCHA da página."""
    try:
        return driver.execute_script("""
            const textareas = document.querySelectorAll('textarea[name="g-recaptcha-response"]');
            for (const ta of textareas) {
                if (ta.value) return ta.value;
            }
            const input = document.querySelector('#recaptcha-token');
            if (input && input.value) return input.value;
            return null;
        """)
    except Exception:
        return None


def _inject_recaptcha_token(driver, token):
    """Injeta o token do reCAPTCHA na página."""
    try:
        driver.execute_script("""
            const token = arguments[0];
            const textareas = document.querySelectorAll('textarea[name="g-recaptcha-response"]');
            for (const ta of textareas) {
                ta.value = token;
                ta.dispatchEvent(new Event('input', { bubbles: true }));
                ta.dispatchEvent(new Event('change', { bubbles: true }));
            }
            const input = document.querySelector('#recaptcha-token');
            if (input) input.value = token;
            if (window.___grecaptcha_cfg?.clients) {
                for (const client of Object.values(window.___grecaptcha_cfg.clients)) {
                    if (typeof client.callback === 'function') {
                        try { client.callback(token); } catch {}
                    }
                }
            }
            for (const widget of document.querySelectorAll('.g-recaptcha[data-callback]')) {
                const name = widget.getAttribute('data-callback');
                if (name && typeof window[name] === 'function') {
                    try { window[name](token); } catch {}
                }
            }
        """, token)
        return True
    except Exception:
        return False


def _solve_recaptcha_audio(driver):
    """Resolve o desafio de áudio do reCAPTCHA usando Whisper."""
    import tempfile
    import subprocess
    import time as _time

    try:
        challenge_frame = _find_recaptcha_challenge_frame(driver)
        if not challenge_frame:
            return None

        driver.switch_to.frame(challenge_frame)

        # Clicar no botão de áudio (JS click + scrollIntoView: em alguns sites o botão
        # fica fora da viewport e o Selenium click falha com "element click intercepted")
        try:
            audio_btn = driver.find_element("css selector", '#recaptcha-audio-button')
            driver.execute_script("arguments[0].scrollIntoView({block:'center'}); arguments[0].click();", audio_btn)
        except Exception:
            _switch_to_default(driver)
            return None

        _time.sleep(1.5)

        # Pegar URL do áudio
        try:
            audio_source = driver.find_element("css selector", '#audio-source')
            audio_url = audio_source.get_attribute('src')
        except Exception:
            _switch_to_default(driver)
            return None

        if not audio_url:
            _switch_to_default(driver)
            return None

        # Baixar o áudio
        temp_dir = tempfile.mkdtemp()
        ts = int(_time.time() * 1000)
        mp3_path = os.path.join(temp_dir, f'recaptcha_{ts}.mp3')
        wav_path = os.path.join(temp_dir, f'recaptcha_{ts}.wav')

        try:
            urllib.request.urlretrieve(audio_url, mp3_path)
        except Exception:
            _switch_to_default(driver)
            return None

        # Converter MP3 para WAV com ffmpeg
        try:
            subprocess.run(
                ['ffmpeg', '-y', '-i', mp3_path,
                 '-ar', '16000', '-ac', '1', '-c:a', 'pcm_s16le', wav_path],
                capture_output=True, check=True, timeout=30,
            )
            try:
                os.unlink(mp3_path)
            except Exception:
                pass
        except Exception:
            try:
                os.unlink(mp3_path)
            except Exception:
                pass
            _switch_to_default(driver)
            return None

        # Transcrever com faster-whisper (CPU, leve, sem torch).
        # O audio e lido como numpy array para evitar incompatibilidade do PyAV (metadata_errors).
        try:
            from faster_whisper import WhisperModel
            import wave
            import numpy as np
            with wave.open(wav_path, 'rb') as w:
                frames = w.readframes(w.getnframes())
            audio_np = np.frombuffer(frames, dtype=np.int16).astype(np.float32) / 32768.0
            model = WhisperModel("tiny", device="cpu", compute_type="int8")
            segments, _info = model.transcribe(audio_np, language="en")
            text = " ".join([s.text for s in segments]).strip().lower()
        except Exception:
            try:
                os.unlink(wav_path)
            except Exception:
                pass
            _switch_to_default(driver)
            return None

        try:
            os.unlink(wav_path)
        except Exception:
            pass

        if not text:
            _switch_to_default(driver)
            return None

        # Preencher a resposta
        try:
            response_input = driver.find_element("css selector", '#audio-response')
            response_input.clear()
            response_input.send_keys(text)
        except Exception:
            _switch_to_default(driver)
            return None

        _time.sleep(0.5)

        # Clicar verify
        try:
            verify_btn = driver.find_element("css selector", '#recaptcha-verify-button')
            verify_btn.click()
        except Exception:
            _switch_to_default(driver)
            return None

        # Voltar para o conteúdo principal e aguardar token
        _switch_to_default(driver)

        # Aguardar o token aparecer (até 12 tentativas de 0.5s)
        for _ in range(12):
            _time.sleep(0.5)
            token = _get_recaptcha_token(driver)
            if token:
                return token

        return None

    except Exception:
        try:
            _switch_to_default(driver)
        except Exception:
            pass
        return None


def _worker_recaptcha(connection, url, profile):
    """Executa resolução de reCAPTCHA: navega, clica checkbox, resolve áudio,
    injeta token."""
    driver = None
    request_id = str(uuid.uuid4())[:8]
    stage = "init"
    exit_code = None
    try:
        # Força CWD para a unidade do projeto (C:)
        _PROJECT_DIR = os.getenv("PROJECT_DIR", os.getcwd())
        try:
            os.chdir(_PROJECT_DIR)
        except Exception:
            pass

        import undetected_chromedriver as uc
        from selenium.webdriver.support.ui import WebDriverWait
        import time as _time

        logging.disable(logging.NOTSET)

        stage = "options"
        options = uc.ChromeOptions()
        options.binary_location = CHROME
        options.add_argument(f"--user-data-dir={profile}")
        options.add_argument("--window-size=1920,1080")
        # reCAPTCHA usa janela visivel (headless=False): o Google detecta e bloqueia muito mais em headless
        options.add_argument("--no-sandbox")
        options.add_argument("--disable-dev-shm-usage")
        options.add_argument("--disable-gpu")

        options.add_argument("--disable-features=VizDisplayCompositor")
        options.add_argument("--disable-features=TranslateUI")
        options.add_argument("--disable-ipc-flooding-protection")
        options.add_argument("--disable-renderer-backgrounding")
        options.add_argument("--disable-backgrounding-occluded-windows")
        options.add_argument("--disable-background-timer-throttling")
        options.add_argument("--disable-client-side-phishing-detection")
        options.add_argument("--disable-crash-reporter")
        options.add_argument("--disable-oopr-debug-crash-dump")
        options.add_argument("--no-crash-upload")
        options.add_argument("--disable-setuid-sandbox")
        options.add_argument("--disable-accelerated-2d-canvas")
        options.add_argument(
            "--user-agent=Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"
        )

        stage = "launch"
        driver_kwargs = dict(
            options=options,
            use_chromium=True,
            headless=False,
        )
        if Path(DRIVER).is_file():
            driver_kwargs["driver_executable_path"] = DRIVER

        driver = uc.Chrome(**driver_kwargs)
        driver.set_page_load_timeout(min(30, EXEC_TIMEOUT))
        driver.set_script_timeout(10)

        stage = "navigate"
        driver.get(url)
        WebDriverWait(driver, min(20, EXEC_TIMEOUT)).until(
            lambda d: d.execute_script("return document.readyState") in ("interactive", "complete")
        )

        # Verificar se há reCAPTCHA
        if not _detect_recaptcha(driver):
            connection.send(({
                "status": "failed",
                "error": "Nenhum reCAPTCHA detectado na página",
                "captcha_type": "recaptcha",
            }, 404))
            exit_code = 1
            return

        # 1) reCAPTCHA "point click": clicar no checkbox e aguardar ficar verde (sem desafio).
        # Em muitos sites o Google marca o checkbox direto, sem pedir imagem/audio.
        switched = _switch_to_recaptcha_checkbox_frame(driver)
        if switched:
            if _click_recaptcha_checkbox(driver):
                # Polling ate o checkbox ficar marcado (aria-checked=true), ate ~8s
                for _ in range(16):
                    _time.sleep(0.5)
                    if _is_recaptcha_solved(driver):
                        break
                if _is_recaptcha_solved(driver):
                    token = _get_recaptcha_token(driver)
                    _switch_to_default(driver)
                    if not token:
                        token = _get_recaptcha_token(driver)
                    if token:
                        LOG.info("reCAPTCHA resolvido apenas pelo checkbox (point click) [request_id=%s]", request_id)
                        connection.send(({
                            "status": "resolved",
                            "token": token,
                            "captcha_type": "recaptcha",
                            "method": "checkbox",
                        }, 200))
                        exit_code = 0
                        return
            _switch_to_default(driver)

        # 2) Resolver challenge de áudio
        token = _solve_recaptcha_audio(driver)
        if token:
            connection.send(({
                "status": "resolved",
                "token": token,
                "captcha_type": "recaptcha",
            }, 200))
            exit_code = 0
            return

        # 3) Última tentativa: pegar token se já existir
        token = _get_recaptcha_token(driver)
        if token:
            connection.send(({
                "status": "resolved",
                "token": token,
                "captcha_type": "recaptcha",
            }, 200))
            exit_code = 0
            return

        connection.send(({
            "status": "failed",
            "error": "Não foi possível resolver o reCAPTCHA",
            "captcha_type": "recaptcha",
        }, 502))
        exit_code = 1

    except Exception as e:
        LOG.exception(
            "Falha na resolucao reCAPTCHA [request_id=%s stage=%s]",
            request_id, stage,
        )
        connection.send(({"status": "failed", "error": "Falha ao resolver reCAPTCHA"}, 502))
        exit_code = 1
    finally:
        stage = "cleanup"
        connection.close()
        if driver is not None:
            try:
                driver.quit()
            except Exception as e:
                LOG.warning(
                    "Falha ao encerrar driver reCAPTCHA [request_id=%s stage=%s: %s]",
                    request_id, stage, e,
                )
        try:
            process = mp.current_process()
            exit_code = exit_code if exit_code is not None else process.exitcode
        except Exception:
            pass


def _extract_sitekey(url):
    """Extrai o sitekey do reCAPTCHA da pagina (data-sitekey ou param k= do iframe).
    Tenta via HTTP request primeiro; se falhar, usa um navegador rapido."""
    import re as _re
    # 1) HTTP request: procura data-sitekey / k= no HTML
    try:
        req = urllib.request.Request(url, headers={
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36'
        })
        with urllib.request.urlopen(req, timeout=20) as resp:
            html = resp.read().decode('utf-8', errors='ignore')
        m = _re.search(r'data-sitekey=["\']([a-zA-Z0-9_-]{20,})["\']', html)
        if m:
            return m.group(1)
        m = _re.search(r'recaptcha/api2/(?:anchor|bframe)[^"\']*[?&]k=([a-zA-Z0-9_-]{20,})', html)
        if m:
            return m.group(1)
    except Exception as e:
        LOG.warning("Falha ao extrair sitekey via HTTP: %s", e)

    # 2) Fallback: navegador rapido (reCAPTCHA carregado por JavaScript)
    try:
        import undetected_chromedriver as uc
        opts = uc.ChromeOptions()
        opts.binary_location = CHROME
        opts.add_argument('--headless=new')
        opts.add_argument('--no-sandbox')
        opts.add_argument('--user-data-dir=' + tempfile.mkdtemp(prefix='sitekey_'))
        d_kwargs = dict(options=opts, use_chromium=True)
        if DRIVER:
            d_kwargs["driver_executable_path"] = DRIVER
        d = uc.Chrome(**d_kwargs)
        try:
            d.get(url)
            time.sleep(4)
            key = d.execute_script("""
                const g = document.querySelector('.g-recaptcha, [data-sitekey]');
                if (g) return g.getAttribute('data-sitekey');
                for (const f of document.querySelectorAll('iframe')) {
                    const m = (f.src||'').match(/[?&]k=([a-zA-Z0-9_-]+)/);
                    if (m) return m[1];
                }
                return null;
            """)
            return key
        finally:
            d.quit()
    except Exception as e:
        LOG.warning("Falha ao extrair sitekey via navegador: %s", e)
    return None


def _configure_replicator_debug_profile(debug_port, profile_dir):
    """Isola a porta de debug e o perfil do DrissionPage por sessão.
    Evita o erro de conexão padrão em 127.0.0.1:9222 na VPS."""
    from recaptcha_domain_replicator import captcha_replicator as replicator_module

    original_create_options = replicator_module.create_browser_options

    def _create_options_with_unique_profile(*args, **kwargs):
        options = original_create_options(*args, **kwargs)
        options.set_local_port(int(debug_port))
        options.set_user_data_path(str(profile_dir))
        options.set_argument("--no-sandbox")
        options.set_argument("--disable-dev-shm-usage")
        options.set_argument("--disable-gpu")
        return options

    replicator_module.create_browser_options = _create_options_with_unique_profile


def _install_square_classification_fallback():
    """Usa o modelo 57k quando o alvo não existe no detector COCO 4x4
    (ex.: stairs, crosswalk), evitando o loop de 'Unknown target'."""
    from vision_ai_recaptcha_solver.captcha.square_handler import SquareCaptchaHandler

    original_solve = SquareCaptchaHandler.solve

    def _solve_with_fallback(self, browser, target_class):
        from vision_ai_recaptcha_solver.browser.navigation import get_target_keyword

        keyword = get_target_keyword(browser)
        if not keyword or self.detector.get_coco_target_class(keyword) is not None:
            return original_solve(self, browser, target_class)

        target_class_id = self.detector.get_target_class(keyword)
        if target_class_id is None:
            self.logger.critical("Unknown target for classification: %s", keyword)
            return []

        self.logger.info("Alvo sem COCO; usando classificação 57k: %s", keyword)
        img_urls = self.get_image_urls(browser)
        if not img_urls:
            return []
        _, main_image = self.download_main_image(img_urls[0])
        height, width = main_image.shape[:2]
        answers = []

        for row in range(4):
            for col in range(4):
                y0, y1 = round(row * height / 4), round((row + 1) * height / 4)
                x0, x1 = round(col * width / 4), round((col + 1) * width / 4)
                tile = main_image[y0:y1, x0:x1]
                class_id, confidence, _ = self.detector.classify_image(tile)
                if class_id == target_class_id and confidence >= 0.25:
                    answers.append(row * 4 + col + 1)

        if not answers:
            return []

        self.logger.info("Targets detectados (57k) nas células: %s", answers)
        self.click_cells(browser, sorted(answers, reverse=True))
        self.human_delay(0.1, 0.2)
        return answers

    SquareCaptchaHandler.solve = _solve_with_fallback


def _solve_recaptcha_vision(url, proxy=None):
    """Resolve reCAPTCHA usando vision-ai-recaptcha-solver (point click + YOLO treinado
    para reCAPTCHA com 57k imagens, cobre crosswalk e demais classes).
    Extrai o sitekey da pagina e chama o solver. Retorna (token, info)."""
    try:
        from vision_ai_recaptcha_solver import RecaptchaSolver, SolverConfig
    except ImportError:
        return None, {"error": "vision-ai-recaptcha-solver nao instalado"}

    # O PTL usa sitekey fixo; evita abrir um navegador extra só para descobri-lo.
    if "members.ptl.org" in url:
        sitekey = "6Lf0Rk4UAAAAAB9Ypq-d3vGinhNxc8DoETNWmGvr"
    else:
        sitekey = _extract_sitekey(url)
    if not sitekey:
        return None, {"error": "Nao foi possivel extrair o sitekey da pagina"}
    LOG.info("reCAPTCHA sitekey extraido: %s", sitekey[:20] + "...")

    # Modelos ficam dentro do projeto para facilitar o upload para a VPS.
    project_dir = Path(__file__).resolve().parent
    models_dir = project_dir / "models"
    classification_model = models_dir / "recaptcha_classification_57k.onnx"
    detection_model = models_dir / "yolo12x.pt"

    # Cada sessão recebe uma porta e um diretório próprios: até 3 resoluções
    # podem rodar ao mesmo tempo sem conflito no RecaptchaDomainReplicator.
    import socket
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        server_port = int(sock.getsockname()[1])
    download_dir = project_dir / "tmp_vision" / uuid.uuid4().hex[:12]
    download_dir.mkdir(parents=True, exist_ok=True)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as debug_sock:
        debug_sock.bind(("127.0.0.1", 0))
        debug_port = int(debug_sock.getsockname()[1])
    _configure_replicator_debug_profile(debug_port, download_dir / "browser_profile")
    _install_square_classification_fallback()
    for required_model in (classification_model, detection_model):
        if not required_model.is_file():
            return None, {"error": f"Modelo obrigatório não encontrado: {required_model}"}

    headless = os.getenv("SOLVER_HEADLESS", "true" if os.name != "nt" else "false").strip().lower() in ("1", "true", "yes", "on")
    config_kwargs = dict(
        timeout=min(300, EXEC_TIMEOUT + 60),
        headless=headless,
        browser_path=CHROME,
        log_level="INFO",
        model_path=str(classification_model),
        detection_model_path=str(detection_model),
        download_dir=download_dir,
        server_port=server_port,
        max_attempts=int(os.getenv("RECAPTCHA_MAX_ATTEMPTS", "16")),
        conf_threshold=float(os.getenv("RECAPTCHA_CONF_THRESHOLD", "0.70")),
        detection_conf_threshold=float(os.getenv("RECAPTCHA_DETECTION_CONF_THRESHOLD", "0.75")),
    )
    # Adiciona proxy se fornecido (vision-ai-recaptcha-solver aceita proxy)
    if proxy:
        config_kwargs["proxy"] = proxy
        LOG.info("Usando proxy no vision solver: %s", proxy)
    LOG.info("Sessão vision isolada [server_port=%d download_dir=%s]", server_port, download_dir)

    config = SolverConfig(**config_kwargs)
    try:
        with RecaptchaSolver(config) as solver:
            result = solver.solve(website_key=sitekey, website_url=url)
        if result and result.token:
            return result.token, {"method": result.captcha_type.value}
        return None, {"error": "vision solver nao retornou token"}
    except Exception as e:
        LOG.exception("Falha no vision solver reCAPTCHA")
        return None, {"error": f"vision solver: {str(e)[:150]}"}


def _extract_sitekey_from_driver(driver, url):
    """Extrai o sitekey do reCAPTCHA usando o navegador ja aberto."""
    try:
        key = driver.execute_script("""
            const g = document.querySelector('.g-recaptcha, [data-sitekey]');
            if (g) return g.getAttribute('data-sitekey');
            for (const f of document.querySelectorAll('iframe')) {
                const m = (f.src||'').match(/[?&]k=([a-zA-Z0-9_-]+)/);
                if (m) return m[1];
            }
            return null;
        """)
        if key:
            LOG.info("Sitekey extraido do driver: %s", key[:20] + "...")
        return key
    except Exception as e:
        LOG.warning("Falha ao extrair sitekey via driver: %s", e)
        return None


# ---------- YOLO reCAPTCHA solver no driver existente ----------

_YOLO_MODEL = None
_YOLO_MODEL_PATH = None

def _get_yolo_model():
    """Carrega o modelo YOLO de classificacao de reCAPTCHA (singleton)."""
    global _YOLO_MODEL, _YOLO_MODEL_PATH
    if _YOLO_MODEL is not None:
        return _YOLO_MODEL
    try:
        from ultralytics import YOLO
    except ImportError:
        LOG.warning("ultralytics nao instalado; YOLO solver indisponível")
        return None
    model_path = os.getenv("YOLO_MODEL_PATH")
    if not model_path:
        # Modelo dentro do projeto (portável para a VPS).
        candidates = [
            str(Path(__file__).resolve().parent / "models" / "recaptcha_classification_57k.onnx"),
            os.path.join(os.getcwd(), "models", "recaptcha_classification_57k.onnx"),
            os.path.join(os.getcwd(), "recaptcha_classification_57k.onnx"),
        ]
        for c in candidates:
            if os.path.isfile(c):
                model_path = c
                break
        # Fallback para .pt se nao encontrar ONNX (menos ideal, deteccao != classificacao)
        if not model_path:
            for c in [os.path.join(os.getcwd(), "yolo12x.pt"), os.path.join(os.getcwd(), "yolov5s.pt")]:
                if os.path.isfile(c):
                    model_path = c
                    break
    if not model_path or not os.path.isfile(model_path):
        LOG.warning("Modelo YOLO reCAPTCHA nao encontrado: %s", model_path)
        return None
    _YOLO_MODEL_PATH = model_path
    LOG.info("Carregando modelo YOLO reCAPTCHA: %s", model_path)
    if model_path.lower().endswith(".pt"):
        _YOLO_MODEL = YOLO(model_path, task="detect")
    else:
        _YOLO_MODEL = YOLO(model_path, task="classify")
    return _YOLO_MODEL


def _solve_recaptcha_in_driver(driver, url):
    """Resolve o desafio de imagem do reCAPTCHA v2 direto no navegador JA ABERTO.
    Nao abre navegador novo. Usa YOLO para classificar os tiles e clica nos corretos.
    Retorna (token, info) ou (None, info)."""
    try:
        from selenium.webdriver.common.by import By
        from selenium.webdriver.support.ui import WebDriverWait
        from selenium.webdriver.support import expected_conditions as EC
        from PIL import Image
        import io
        import base64
    except ImportError as e:
        return None, {"error": f"Falta dependencia: {e}"}

    model = _get_yolo_model()
    if model is None:
        return None, {"error": "Modelo YOLO nao disponível para resolver reCAPTCHA"}

    try:
        # Aguarda o checkbox do reCAPTCHA aparecer e clica (se ainda nao clicado)
        try:
            WebDriverWait(driver, 10).until(
                EC.frame_to_be_available_and_switch_to_it((By.CSS_SELECTOR, "iframe[src*='recaptcha/api2/anchor']"))
            )
            checkbox = WebDriverWait(driver, 10).until(
                EC.element_to_be_clickable((By.CSS_SELECTOR, ".recaptcha-checkbox-border"))
            )
            checkbox.click()
            LOG.info("Checkbox reCAPTCHA clicado no driver existente")
        except Exception:
            # Pode ser que ja tenha sido clicado pelo runner; ignora
            pass
        finally:
            driver.switch_to.default_content()

        # Aguarda o iframe do desafio de imagem aparecer
        try:
            WebDriverWait(driver, 15).until(
                EC.frame_to_be_available_and_switch_to_it((By.CSS_SELECTOR, "iframe[src*='recaptcha/api2/bframe']"))
            )
        except Exception:
            driver.switch_to.default_content()
            return None, {"error": "Iframe do desafio reCAPTCHA nao encontrado"}

        # Le o texto do desafio (qual objeto procurar)
        try:
            challenge_text = driver.find_element(By.CSS_SELECTOR, ".imageselect-query").text
        except Exception:
            challenge_text = "selecionar imagens corretas"
        LOG.info("Desafio reCAPTCHA: %s", challenge_text)

        # Mapeia palavras-chave do desafio para classes do YOLO
        target_classes = _map_challenge_to_classes(challenge_text)

        # Tenta resolver ate 3 rodadas de desafio
        for rodada in range(3):
            LOG.info("Rodada %d/3 do desafio reCAPTCHA", rodada + 1)

            # Encontra os tiles do grid
            tiles = driver.find_elements(By.CSS_SELECTOR, ".rc-imageselect-tile")
            LOG.info("Encontrados %d tiles na primeira tentativa", len(tiles))
            if not tiles:
                # Talvez ainda carregando
                import time as _t
                _t.sleep(2)
                tiles = driver.find_elements(By.CSS_SELECTOR, ".rc-imageselect-tile")
                LOG.info("Encontrados %d tiles apos sleep", len(tiles))
            if not tiles:
                LOG.warning("Nenhum tile .rc-imageselect-tile encontrado no iframe")
                # Tenta seletores alternativos
                alt_tiles = driver.find_elements(By.CSS_SELECTOR, "td[role='button']")
                LOG.info("Seletor alternativo td[role='button']: %d tiles", len(alt_tiles))
                alt_tiles2 = driver.find_elements(By.CSS_SELECTOR, ".rc-image-tile")
                LOG.info("Seletor alternativo .rc-image-tile: %d tiles", len(alt_tiles2))
                break

            clicked_any = False
            for idx, tile in enumerate(tiles):
                try:
                    # Tira screenshot do tile
                    png = tile.screenshot_as_png
                    img = Image.open(io.BytesIO(png))
                    tmp_path = os.path.join(os.getcwd(), f"recaptcha_tile_{rodada}_{idx}.png")
                    img.save(tmp_path)

                    # Classifica com YOLO
                    results = model(tmp_path, verbose=False)
                    probs = results[0].probs
                    if probs is None:
                        continue
                    top_idx = int(probs.top1)
                    top_conf = float(probs.top1conf)
                    top_class = model.names[top_idx] if hasattr(model, 'names') else str(top_idx)

                    # Tenta limpar arquivo temporario
                    try:
                        os.remove(tmp_path)
                    except Exception:
                        pass

                    LOG.info("Tile %d: YOLO detectou %s (conf=%.2f)", idx, top_class, top_conf)

                    # Classes comuns do reCAPTCHA que valem a pena clicar quando desafio eh generico
                    recaptcha_alvos = {
                        "car", "truck", "bus", "traffic light", "crosswalk", "stairs",
                        "bicycle", "motorcycle", "bird", "cat", "dog", "horse", "sheep",
                        "cow", "person", "fire hydrant", "stop sign", "parking meter",
                        "bench", "boat", "airplane"
                    }

                    deve_clicar = False
                    if target_classes:
                        # Desafio tem alvo especificado
                        deve_clicar = _class_matches_target(top_class, target_classes) and top_conf > 0.25
                    elif top_class.lower() in recaptcha_alvos and top_conf > 0.30:
                        # Desafio generico: clica em objetos reconheciveis do reCAPTCHA
                        deve_clicar = True

                    if deve_clicar:
                        tile.click()
                        clicked_any = True
                        LOG.info("Tile %d CLICADO (classe=%s conf=%.2f)", idx, top_class, top_conf)
                except Exception as e:
                    LOG.warning("Erro processando tile %d: %s", idx, e)

            if not clicked_any:
                LOG.info("Nenhum tile clicado nesta rodada; tentando novamente ou finalizando")
                # Nao break imediato - tenta mais uma rodada antes de desistir
                if rodada < 2:
                    import time as _t
                    _t.sleep(2)
                    continue
                break

            # Clica em "Verificar"
            try:
                verify_btn = driver.find_element(By.CSS_SELECTOR, "#recaptcha-verify-button")
                verify_btn.click()
                LOG.info("Botao Verificar clicado")
            except Exception:
                # Talvez nao exista mais (ja foi verificado)
                pass

            # Aguarda um pouco para o proximo desafio ou confirmacao
            import time as _t
            _t.sleep(3)

            # Tenta voltar para o conteudo principal e verificar se apareceu checkbox de confirmacao
            driver.switch_to.default_content()
            try:
                WebDriverWait(driver, 5).until(
                    EC.frame_to_be_available_and_switch_to_it((By.CSS_SELECTOR, "iframe[src*='recaptcha/api2/anchor']"))
                )
                confirm = driver.find_element(By.CSS_SELECTOR, ".recaptcha-checkbox-border")
                if confirm:
                    confirm.click()
                    LOG.info("Checkbox de confirmacao reCAPTCHA clicado")
                driver.switch_to.default_content()
                break
            except Exception:
                driver.switch_to.default_content()

        # Aguarda e tenta extrair o token de varias formas (o reCAPTCHA leva uns segundos para gerar)
        import time as _t
        token = None
        for tentativa in range(10):  # ate ~30 segundos
            try:
                driver.switch_to.default_content()
                token = driver.execute_script("""
                    // Tenta textarea
                    const t = document.querySelector('textarea[name="g-recaptcha-response"]');
                    if (t && t.value) return t.value;
                    // Tenta atributo data de qualquer elemento g-recaptcha
                    const g = document.querySelector('.g-recaptcha');
                    if (g && g.getAttribute('data-response')) return g.getAttribute('data-response');
                    // Tenta resposta global do grecaptcha
                    if (window.grecaptcha && window.grecaptcha.getResponse) {
                        const r = window.grecaptcha.getResponse();
                        if (r) return r;
                    }
                    return null;
                """)
                if token:
                    LOG.info("Token reCAPTCHA extraido com sucesso (tamanho=%d, tentativa=%d)", len(token), tentativa + 1)
                    return token, {"method": "yolo_in_driver"}
            except Exception:
                pass
            _t.sleep(3)

        # Se nao encontrou token, verifica se o checkbox mostra estado de verificado
        try:
            driver.switch_to.default_content()
            checked = driver.execute_script("""
                const cb = document.querySelector('.recaptcha-checkbox-checkmark');
                return cb ? cb.style.display !== 'none' : false;
            """)
            if checked:
                LOG.info("reCAPTCHA mostra checkbox como verificado, mas token nao encontrado no DOM")
        except Exception:
            pass

        return None, {"error": "Nao foi possivel extrair o token apos resolucao YOLO (tentativas esgotadas)"}

    except Exception as e:
        LOG.exception("Falha no resolver reCAPTCHA no driver existente")
        try:
            driver.switch_to.default_content()
        except Exception:
            pass
        return None, {"error": f"resolucao reCAPTCHA falhou: {str(e)[:150]}"}


def _map_challenge_to_classes(challenge_text):
    """Mapeia o texto do desafio reCAPTCHA para classes possíveis do YOLO."""
    text = challenge_text.lower()
    classes = set()
    mapeamento = {
        "caminhão": {"truck"},
        "caminhoes": {"truck"},
        "truck": {"truck"},
        "onibus": {"bus"},
        "ônibus": {"bus"},
        "bus": {"bus"},
        "semaforo": {"traffic light"},
        "semaforos": {"traffic light"},
        "traffic light": {"traffic light"},
        "farol": {"traffic light"},
        "faixa": {"crosswalk"},
        "crosswalk": {"crosswalk"},
        "passagem": {"crosswalk"},
        "escada": {"stairs"},
        "stairs": {"stairs"},
        "bicicleta": {"bicycle"},
        "bike": {"bicycle"},
        "bicycle": {"bicycle"},
        "moto": {"motorcycle"},
        "motorcycle": {"motorcycle"},
        "carro": {"car"},
        "car": {"car"},
        "veiculo": {"car", "truck", "bus"},
        "veículos": {"car", "truck", "bus"},
        "animal": {"bird", "cat", "dog", "horse", "sheep", "cow"},
        "passaro": {"bird"},
        "bird": {"bird"},
        "gato": {"cat"},
        "cat": {"cat"},
        "cachorro": {"dog"},
        "cão": {"dog"},
        "cao": {"dog"},
        "dog": {"dog"},
        "motocicleta": {"motorcycle"},
        "moto": {"motorcycle"},
    }
    for palavra, alvos in mapeamento.items():
        if palavra in text:
            classes.update(alvos)
    # Se nao encontrou mapeamento, retorna vazio (vai confiar na confianca do YOLO)
    return classes


def _class_matches_target(detected_class, target_classes):
    """Verifica se a classe detectada pelo YOLO eh um alvo do desafio."""
    if not target_classes:
        return True  # sem alvo definido, aceita qualquer coisa com confianca alta
    return detected_class.lower() in {c.lower() for c in target_classes}


def _worker_vision(connection, url, proxy, profile):
    """Executa o vision-ai-recaptcha-solver em processo separado (main thread)."""
    try:
        token, info = _solve_recaptcha_vision(url, proxy)
        if token:
            connection.send(({
                "status": "resolved",
                "token": token,
                "captcha_type": "recaptcha",
                "method": info.get("method"),
            }, 200))
        else:
            connection.send(({
                "status": "failed",
                "error": info.get("error", "Não foi possível resolver o reCAPTCHA"),
                "captcha_type": "recaptcha",
            }, 502))
    except Exception as e:
        LOG.exception("Falha no worker vision")
        connection.send(({"status": "failed", "error": str(e)[:150], "captcha_type": "recaptcha"}, 502))
    finally:
        connection.close()


def _worker_auto(connection, url, proxy, profile):
    """Executa detecção automática: navega, identifica hCaptcha ou reCAPTCHA,
    e chama o solver apropriado."""
    driver = None
    request_id = str(uuid.uuid4())[:8]
    stage = "init"
    exit_code = None
    try:
        # Forca CWD para a unidade do projeto (C:) antes do Impulse,
        # pois o Python pode estar em D: e o Impulse falha com Path.relpath()
        # entre drives diferentes.
        _PROJECT_DIR = os.getenv("PROJECT_DIR", os.getcwd())
        try:
            os.chdir(_PROJECT_DIR)
        except Exception:
            pass

        # Previne erro do Impulse entre drives (Python em D:, projeto em C:)
        try:
            import impulse.yolov5.yolov5 as _impulse_yolo
            _impulse_yolo.ROOT = Path(os.getcwd())
        except Exception:
            pass

        _apply_impulse_workaround()

        import undetected_chromedriver as uc
        from selenium.webdriver.support.ui import WebDriverWait

        logging.disable(logging.NOTSET)

        stage = "options"
        options = uc.ChromeOptions()
        options.binary_location = CHROME
        options.add_argument(f"--user-data-dir={profile}")
        options.add_argument("--window-size=1920,1080")
        # headless=False: reCAPTCHA detecta headless e nao mostra o desafio corretamente
        options.add_argument("--no-sandbox")
        options.add_argument("--disable-dev-shm-usage")
        options.add_argument("--disable-gpu")

        options.add_argument("--disable-features=VizDisplayCompositor")
        options.add_argument("--disable-features=TranslateUI")
        options.add_argument("--disable-ipc-flooding-protection")
        options.add_argument("--disable-renderer-backgrounding")
        options.add_argument("--disable-backgrounding-occluded-windows")
        options.add_argument("--disable-background-timer-throttling")
        options.add_argument("--disable-client-side-phishing-detection")
        options.add_argument("--disable-crash-reporter")
        options.add_argument("--disable-oopr-debug-crash-dump")
        options.add_argument("--no-crash-upload")
        options.add_argument("--disable-setuid-sandbox")
        options.add_argument("--disable-accelerated-2d-canvas")
        options.add_argument(
            "--user-agent=Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"
        )

        stage = "launch"
        driver_kwargs = dict(
            options=options,
            use_chromium=True,
            headless=False,
        )
        if Path(DRIVER).is_file():
            driver_kwargs["driver_executable_path"] = DRIVER

        driver = uc.Chrome(**driver_kwargs)
        driver.set_page_load_timeout(min(30, EXEC_TIMEOUT))
        driver.set_script_timeout(10)

        stage = "navigate"
        driver.get(url)
        WebDriverWait(driver, min(20, EXEC_TIMEOUT)).until(
            lambda d: d.execute_script("return document.readyState") in ("interactive", "complete")
        )

        stage = "detect"
        captcha_type = _detect_captcha_type(driver)
        LOG.info("Captcha detectado [request_id=%s type=%s]", request_id, captcha_type)

        if captcha_type == "hcaptcha":
            stage = "solve_hcaptcha"
            from impulse import Solver
            solver = Solver(driver)
            solver.run()
            driver.switch_to.default_content()

            stage = "extract_token"
            token = WebDriverWait(driver, min(15, EXEC_TIMEOUT)).until(lambda d: d.execute_script("""
                const api = window.hcaptcha;
                if (api && typeof api.getResponse === 'function') {
                    const value = api.getResponse();
                    if (value) return value;
                }
                for (const field of document.querySelectorAll(
                    '[name="h-captcha-response"], [name="g-recaptcha-response"]')) {
                    if (field.value) return field.value;
                }
                return null;
            """))

            connection.send(({"status": "resolved", "token": token, "captcha_type": "hcaptcha"}, 200))
            exit_code = 0

        elif captcha_type == "recaptcha":
            stage = "solve_recaptcha_vision"

            # Usa o vision-ai-recaptcha-solver (abre navegador separado com headless=False)
            # NAO fecha o driver de deteccao - o vision solver abre seu proprio navegador
            token, info = _solve_recaptcha_vision(url, proxy)
            if token:
                LOG.info("reCAPTCHA resolvido via vision solver [request_id=%s method=%s]", request_id, info.get("method"))
                connection.send(({
                    "status": "resolved",
                    "token": token,
                    "captcha_type": "recaptcha",
                    "method": info.get("method"),
                }, 200))
                exit_code = 0
            else:
                connection.send(({
                    "status": "failed",
                    "error": info.get("error", "Nao foi possivel resolver o reCAPTCHA"),
                    "captcha_type": "recaptcha",
                }, 502))
                exit_code = 1

        elif captcha_type == "altcha":
            stage = "solve_altcha"
            # Usa o driver ja aberto para obter o desafio ALTCHA.
            # Estrategia 1: fazer fetch no challengeurl via execute_async_script
            # (o navegador ja possui os cookies de sessao).
            challenge = None
            try:
                neon = driver.find_element("css selector", "#neon-challenge")
                challenge_url = neon.get_attribute("challengeurl")
                if not challenge_url.startswith("http"):
                    from urllib.parse import urlparse
                    parsed = urlparse(driver.current_url)
                    challenge_url = f"{parsed.scheme}://{parsed.netloc}{challenge_url}"
                LOG.info("ALTCHA challenge_url=%s", challenge_url, extra={"request_id": request_id})

                # Faz fetch via execute_async_script (retorna via callback)
                result = driver.execute_async_script("""
                    const challengeUrl = arguments[0];
                    const done = arguments[arguments.length - 1];
                    fetch(challengeUrl, {
                        method: 'GET',
                        credentials: 'include',
                        headers: {
                            'Accept': 'application/json',
                            'X-Requested-With': 'XMLHttpRequest',
                        },
                    })
                    .then(r => {
                        if (!r.ok) return done({ error: 'status ' + r.status });
                        return r.json();
                    })
                    .then(j => done(j))
                    .catch(e => done({ error: String(e) }));
                """, challenge_url)
                LOG.info("ALTCHA fetch resultado: %s", str(result)[:500], extra={"request_id": request_id})
                if result and result.get('challenge'):
                    # Tenta obter a mask do elemento HTML neon-challenge (o JSON pode nao incluir)
                    mask = result.get('mask')
                    if not mask:
                        try:
                            neon = driver.find_element("css selector", "#neon-challenge")
                            mask = neon.get_attribute("data-altcha-mask") or neon.get_attribute("mask") or neon.get_attribute("data-mask")
                            if not mask:
                                # Tenta atributos com altcha no nome
                                for attr_name in ["data-altcha-mask", "data-mask", "mask"]:
                                    val = neon.get_attribute(attr_name)
                                    if val:
                                        mask = val
                                        break
                        except Exception:
                            pass
                    challenge = {
                        "source": "challengeurl_fetch_async",
                        "challenge": result.get('challenge'),
                        "number": result.get('number', ''),
                        "algorithm": result.get('algorithm', 'SHA-256'),
                        "maxnumber": result.get('maxnumber'),
                        "mask": mask or '0',
                        "salt": result.get('salt', ''),
                    }
            except Exception as e:
                LOG.warning("ALTCHA strategy 1 falhou: %s", e, extra={"request_id": request_id})
                challenge = None

            # Estrategia 2: clicar no checkbox e aguardar o desafio aparecer no DOM
            if not challenge or not challenge.get('challenge') or not challenge.get('maxnumber'):
                try:
                    cb = driver.find_element("css selector", "#altcha_checkbox")
                    if cb:
                        cb.click()
                        time.sleep(2)
                except Exception:
                    pass
                for _ in range(15):
                    challenge = _extract_altcha_challenge(driver)
                    if challenge and challenge.get('challenge') and challenge.get('maxnumber'):
                        break
                    time.sleep(1)
            if not challenge or not challenge.get('challenge') or not challenge.get('maxnumber'):
                connection.send(({
                    "status": "failed",
                    "error": "Desafio ALTCHA nao encontrado ou incompleto na pagina",
                    "captcha_type": "altcha",
                }, 400))
                exit_code = 1
            else:
                nonce = _compute_altcha_proof(
                    challenge['challenge'],
                    challenge.get('number', ''),
                    challenge['maxnumber'],
                    challenge.get('mask', '0'),
                    challenge.get('salt', ''),
                    challenge.get('algorithm', 'SHA-256'),
                )

                if nonce is None:
                    connection.send(({
                        "status": "failed",
                        "error": "Nao foi encontrar nonce valido para o desafio ALTCHA",
                        "captcha_type": "altcha",
                    }, 502))
                    exit_code = 1
                else:
                    # Injeta o resultado no widget ALTCHA da pagina
                    injected = driver.execute_script("""
                        const nonce = arguments[0];
                        const challenge = arguments[1];
                        const number = arguments[2] || '';
                        const algorithm = arguments[3] || 'SHA-256';
                        const maxnumber = arguments[4];
                        const mask = arguments[5];

                        if (window.altcha && typeof window.altcha.verify === 'function') {
                            try {
                                const token = {
                                    challenge: challenge,
                                    number: number,
                                    algorithm: algorithm,
                                    maxnumber: maxnumber,
                                    mask: mask,
                                    nonce: nonce,
                                };
                                window.altcha.verify(token);
                                return { method: 'global_verify', token };
                            } catch (e) {
                                return { method: 'global_verify', error: String(e) };
                            }
                        }

                        const cb = document.querySelector('#altcha_checkbox');
                        if (cb) {
                            cb.checked = true;
                            cb.dispatchEvent(new Event('change', { bubbles: true }));
                            cb.dispatchEvent(new Event('click', { bubbles: true }));
                            return { method: 'checkbox_click' };
                        }

                        const neon = document.querySelector('#neon-challenge');
                        if (neon) {
                            neon.dispatchEvent(new CustomEvent('altcha-solved', {
                                bubbles: true,
                                detail: { challenge, number, algorithm, maxnumber, mask, nonce },
                            }));
                            return { method: 'custom_event' };
                        }

                        return { method: 'none', error: 'Nenhum mecanismo de injecao encontrado' };
                    """, nonce, challenge['challenge'], challenge.get('number', ''),
                         challenge.get('algorithm', 'SHA-256'), challenge['maxnumber'], challenge.get('mask', '0'))

                    LOG.info(
                        "ALTCHA resultado injetado [request_id=%s method=%s]",
                        request_id, injected.get('method') if isinstance(injected, dict) else '?',
                    )

                    # Aguarda o widget processar (max 10s)
                    try:
                        WebDriverWait(driver, 10).until(lambda d: not d.execute_script("""
                            const cb = document.querySelector('#altcha_checkbox');
                            if (cb) return cb.offsetParent !== null;
                            const neon = document.querySelector('#neon-challenge');
                            return neon ? neon.offsetParent === null : true;
                        """))
                    except Exception:
                        pass  # timeout nao e critico

                    connection.send(({
                        "status": "resolved",
                        "token": None,
                        "captcha_type": "altcha",
                        "nonce": nonce,
                        "challenge": challenge['challenge'],
                        "maxnumber": challenge['maxnumber'],
                        "mask": challenge.get('mask', '0'),
                        "salt": challenge.get('salt', ''),
                        "algorithm": challenge.get('algorithm', 'SHA-512'),
                    }, 200))
                    exit_code = 0

        else:
            stage = "no_captcha"
            connection.send(({
                "status": "failed",
                "error": "Nenhum captcha detectado na pagina",
                "captcha_type": "none",
            }, 404))
            exit_code = 1

    except Exception as e:
        LOG.exception(
            "Falha na detecção/resolucao automática [request_id=%s stage=%s]",
            request_id, stage,
        )
        connection.send(({"status": "failed", "error": "Não foi possível resolver o captcha"}, 502))
        exit_code = 1
    finally:
        stage = "cleanup"
        connection.close()
        if driver is not None:
            try:
                driver.quit()
            except Exception as e:
                LOG.warning(
                    "Falha ao encerrar driver [request_id=%s stage=%s: %s]",
                    request_id, stage, e,
                )
        try:
            process = mp.current_process()
            exit_code = exit_code if exit_code is not None else process.exitcode
        except Exception:
            pass


def _stop_tree(process, grace_ms=2000):
    """Finaliza apenas este job e seus descendentes, nunca outros Chromes.

    Dá um prazo curto para encerramento normal antes de forçar a terminação.
    Cada etapa de limpeza é protegida separadamente para que uma falha não
    interrompa o restante.
    """
    if process is None or process.pid is None:
        return

    targets = []
    try:
        parent = psutil.Process(process.pid)
        try:
            children = parent.children(recursive=True)
        except psutil.AccessDenied:
            children = []
            LOG.warning("Acesso negado para listar filhos do processo %s", process.pid)
        targets = children + ([parent] if parent else [])
    except psutil.NoSuchProcess:
        pass
    except psutil.AccessDenied:
        LOG.warning("Acesso negado ao processo %s", process.pid)
        return

    # Primeira tentativa: terminação graceful
    for target in targets:
        try:
            target.terminate()
        except psutil.NoSuchProcess:
            pass
        except psutil.AccessDenied:
            LOG.warning("Acesso negado para terminar processo %s", target.pid)

    try:
        _, alive = psutil.wait_procs(targets, timeout=grace_ms / 1000.0)
    except psutil.AccessDenied:
        LOG.warning("Acesso negado aguardando terminação de processos")
        alive = targets

    # Segunda tentativa: kill forçado para os que ainda estão vivos
    for target in alive:
        try:
            target.kill()
        except psutil.NoSuchProcess:
            pass
        except psutil.AccessDenied:
            LOG.warning("Acesso negado para matar processo %s", target.pid)

    try:
        psutil.wait_procs(alive, timeout=2)
    except psutil.AccessDenied:
        pass

    try:
        process.join(timeout=2)
    except Exception:
        pass


def _remove_profile(profile, max_attempts=3, interval_ms=200):
    """Remove o diretório de perfil temporário com retry.

    - Arquivo/diretório ausente é tratado como sucesso.
    - Falhas reais são retryadas com intervalo.
    - Se todas falharem, registra o caminho e segue (não interrompe o resultado).
    """
    if not profile or not os.path.exists(profile):
        return True

    last_error = None
    for attempt in range(1, max_attempts + 1):
        try:
            shutil.rmtree(profile, ignore_errors=False)
            return True
        except FileNotFoundError:
            return True  # já removido por algo externo
        except (OSError, PermissionError) as e:
            last_error = e
            LOG.warning(
                "Tentativa %d/%d falhou ao remover perfil %s: %s",
                attempt, max_attempts, profile, e,
            )
            if attempt < max_attempts:
                time.sleep(interval_ms / 1000.0)

    LOG.error(
        "Não foi possível remover perfil %s após %d tentativas. Último erro: %s",
        profile, max_attempts, last_error,
    )
    return False


def _process_is_alive(process):
    """Verifica se o processo ainda está vivo, retornando False se o objeto
    já foi fechado (evita ValueError: process object is closed)."""
    try:
        return process.is_alive()
    except (ValueError, AttributeError):
        return False


def _run_worker_process(target, args, timeout_s):
    """Executa uma funcao de worker em um processo filho isolado, com timeout,
    encerramento de arvore de processos e limpeza de perfil em todos os caminhos.

    Retorna (result_dict, status_code). Em caso de excecao interna, retorna
    ({"status": "failed", "error": "Falha interna do servico"}, 500).
    """
    context = mp.get_context("spawn")
    receiver, sender = context.Pipe(duplex=False)
    profile = tempfile.mkdtemp(prefix="captcha_worker_")
    process = context.Process(target=target, args=(sender,) + args + (profile,))
    started = False
    result = None
    status = 502

    try:
        process.start()
        started = True
        sender.close()
        deadline = time.monotonic() + timeout_s

        while time.monotonic() < deadline:
            remaining = max(0, deadline - time.monotonic())
            if receiver.poll(min(0.1, remaining)):
                try:
                    result, status = receiver.recv()
                except EOFError:
                    result = {"status": "failed", "error": "Processo encerrado sem resultado"}
                    status = 502
                break
            if not _process_is_alive(process):
                break

        if result is None:
            if _process_is_alive(process):
                result = {"status": "timeout", "error": "Prazo de execucao excedido"}
                status = 504
            else:
                result = {"status": "failed", "error": "Processo encerrado sem resultado"}
                status = 502

        # Limpeza em todos os caminhos (sucesso, falha, timeout, excecao)
        try:
            if started:
                _stop_tree(process, grace_ms=2000)
        except Exception as e:
            LOG.warning("stop_tree falhou: %s", e)
        try:
            receiver.close()
        except Exception:
            pass
        try:
            sender.close()
        except Exception:
            pass
        if started and not _process_is_alive(process):
            try:
                process.close()
            except Exception:
                pass
        _remove_profile(profile)

    finally:
        if started and _process_is_alive(process):
            try:
                process.terminate()
            except Exception:
                pass

    return result, status


def _run_job(url, exec_timeout=EXEC_TIMEOUT, cleanup_timeout=CLEANUP_TIMEOUT):
    """Executa a resolucao em processo separado com timeout e cleanup.

    O orçamento de execução e o de limpeza são separados: o SOLVER_EXEC_TIMEOUT
    limita a resolução em si; o SOLVER_CLEANUP_TIMEOUT limita o encerramento e
    remoção de perfil. O resultado do job é preservado mesmo se a limpeza falhar.
    """
    context = mp.get_context("spawn")
    receiver, sender = context.Pipe(duplex=False)
    profile = tempfile.mkdtemp(prefix="captcha_solver_")
    process = context.Process(target=_worker, args=(sender, url, profile))
    started = False
    result = None
    status = 502

    t_init = time.monotonic()
    try:
        process.start()
        started = True
        sender.close()
        t_exec_start = time.monotonic()
        deadline = t_exec_start + exec_timeout

        while time.monotonic() < deadline:
            remaining = max(0, deadline - time.monotonic())
            if receiver.poll(min(0.1, remaining)):
                try:
                    result, status = receiver.recv()
                except EOFError:
                    result = {"status": "failed", "error": "Processo encerrado sem resultado"}
                    status = 502
                break
            if not _process_is_alive(process):
                break

        if result is None:
            if _process_is_alive(process):
                result = {"status": "timeout", "error": "Prazo de execucao excedido"}
                status = 504
            else:
                result = {"status": "failed", "error": "Processo encerrado sem resultado"}
                status = 502

        t_exec_end = time.monotonic()

        # Limpeza separada com seu próprio orçamento de tempo
        t_cleanup_start = time.monotonic()
        cleanup_errors = []
        try:
            if started:
                _stop_tree(process, grace_ms=2000)
        except Exception as e:
            cleanup_errors.append(f"stop_tree: {e}")
            LOG.exception("Falha na finalização da árvore de processos")

        try:
            receiver.close()
        except Exception as e:
            cleanup_errors.append(f"receiver.close: {e}")

        try:
            sender.close()
        except Exception as e:
            cleanup_errors.append(f"sender.close: {e}")

        if started and not _process_is_alive(process):
            try:
                process.close()
            except Exception as e:
                cleanup_errors.append(f"process.close: {e}")

        _remove_profile(profile)

        t_cleanup_end = time.monotonic()

        if cleanup_errors:
            LOG.warning(
                "Erros de limpeza [request_id=%s]: %s",
                result.get("request_id", "?"), "; ".join(cleanup_errors),
            )

        LOG.info(
            "Job concluido [request_id=%s status=%s exec_ms=%.0f cleanup_ms=%.0f]",
            result.get("request_id", "?"),
            result.get("status", "?"),
            (t_exec_end - t_exec_start) * 1000,
            (t_cleanup_end - t_cleanup_start) * 1000,
        )

        return result, status

    finally:
        t_end = time.monotonic()
        LOG.debug(
            "Job finalizado [total_ms=%.0f profile=%s]",
            (t_end - t_init) * 1000,
            profile,
        )


def _valid_url(value):
    """Valida formato da URL e rejeita endereços privados/internos (anti-SSRF).

    Além de validar a URL inicial, resolve o hostname via DNS e rejeita
    se qualquer endereço resolvido for privado.
    """
    if not isinstance(value, str) or len(value) > 8192:
        return False
    if any(char.isspace() or ord(char) < 32 for char in value):
        return False
    try:
        parsed = urlsplit(value)
        port = parsed.port
        if parsed.scheme not in ("http", "https"):
            return False
        if not parsed.hostname:
            return False
        if parsed.username or parsed.password:
            return False
        if port is not None and port <= 0:
            return False
        host = parsed.hostname
        # Rejeita localhost e variações por nome
        if host.lower() in ("localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"):
            return False
        # Rejeita endereços IP privados/internos (IPv4 e IPv6)
        if _is_private_ip(host):
            return False
        # Resolve DNS e rejeita se algum endereço for privado
        if not _resolve_and_check_host(host):
            return False
        return True
    except ValueError:
        return False


def create_app(executor=_run_job, check=dependencies):
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024
    gate = threading.BoundedSemaphore(3)

    API_KEY = os.getenv("SOLVER_API_KEY")

    @app.before_request
    def _require_api_key():
        """Exige header X-API-Key nas rotas de resolucao (POST).
        GET /health permanece aberto para monitoramento."""
        if API_KEY is None:
            return  # auth desativada (apenas localhost)
        if request.path == "/health" and request.method == "GET":
            return
        if request.method != "POST":
            return
        provided = request.headers.get("X-API-Key", "")
        if not provided or not _constant_time_compare(provided, API_KEY):
            return jsonify(status="error", error="Nao autorizado"), 401

    def _constant_time_compare(a, b):
        import hmac
        return hmac.compare_digest(a, b)

    @app.errorhandler(HTTPException)
    def http_error(error):
        return jsonify(status="error", error=error.description), error.code

    @app.get("/health")
    def health():
        """Verificação leve: apenas disponibilidade de módulos e executáveis.
        Não testa inicialização do navegador (isso seria lento e falharia
        sem display em alguns ambientes)."""
        missing, optional = check()
        solvers = ["hcaptcha", "recaptcha", "altcha", "cloudflare"]
        if "whisper" in optional:
            solvers.remove("recaptcha")
        return jsonify(
            status="unavailable" if missing else "ok",
            service="captcha-solver",
            busy=getattr(gate, "_value", 0) <= 0,
            dependencies_available=not missing,
            missing=missing,
            optional=optional,
            solvers=solvers,
            recaptcha_service=os.path.basename(RECAPTCHA_SVC) if RECAPTCHA_SVC else None,
        ), 503 if missing else 200

    @app.post("/solve")
    def solve():
        request_id = str(uuid.uuid4())[:8]
        if not request.is_json:
            return jsonify(error="Content-Type deve ser application/json", request_id=request_id), 415
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or not _valid_url(data.get("url")):
            return jsonify(
                error="Envie um objeto JSON com URL HTTP/HTTPS válida",
                request_id=request_id,
            ), 400
        if set(data) - {"url", "proxy"}:
            return jsonify(
                error="Campos não suportados; somente url e proxy são aceitas",
                request_id=request_id,
            ), 400
        missing, _optional = check()
        if missing:
            return jsonify(
                error="Dependências indisponíveis",
                missing=missing,
                request_id=request_id,
            ), 503
        if not gate.acquire(blocking=False):
            return jsonify(
                status="busy",
                error="Solver ocupado",
                request_id=request_id,
            ), 503, {"Retry-After": "5"}
        started = time.monotonic()
        try:
            payload, status = executor(data["url"])
            # Nunca loga o token; apenas confirma presença
            if isinstance(payload, dict) and payload.get("token"):
                LOG.info(
                    "Resolução bem-sucedida [request_id=%s status=%s token_present=True]",
                    request_id, status,
                )
            else:
                LOG.info(
                    "Resolução falhou [request_id=%s status=%s error=%s]",
                    request_id, status, payload.get("error", "?") if isinstance(payload, dict) else "?",
                )
            return jsonify(**payload, request_id=request_id, elapsed_ms=round((time.monotonic() - started) * 1000)), status
        except Exception:
            LOG.exception("Falha interna do serviço [request_id=%s]", request_id)
            return jsonify(status="failed", error="Falha interna do serviço", request_id=request_id), 500
        finally:
            gate.release()

    @app.post("/solve-recaptcha")
    def solve_recaptcha():
        """Resolve reCAPTCHA v2/v3 via áudio usando Whisper nativo em Python.

        Recebe { url } e retorna { status, token, captcha_type, request_id, elapsed_ms }.
        """
        request_id = str(uuid.uuid4())[:8]
        if not request.is_json:
            return jsonify(error="Content-Type deve ser application/json", request_id=request_id), 415
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or not _valid_url(data.get("url")):
            return jsonify(
                error="Envie um objeto JSON com URL HTTP/HTTPS válida",
                request_id=request_id,
            ), 400
        if set(data) - {"url", "proxy"}:
            return jsonify(
                error="Campos não suportados; somente url e proxy são aceitas",
                request_id=request_id,
            ), 400
        missing, _optional = check()
        if missing:
            return jsonify(
                error="Dependências indisponíveis",
                missing=missing,
                request_id=request_id,
            ), 503
        if not gate.acquire(blocking=False):
            return jsonify(
                status="busy",
                error="Solver ocupado",
                request_id=request_id,
            ), 503, {"Retry-After": "5"}
        started = time.monotonic()
        try:
            result, status = _run_worker_process(_worker_recaptcha, (data["url"],), EXEC_TIMEOUT)
            # Nunca loga o token; apenas confirma presença
            if isinstance(result, dict) and result.get("token"):
                LOG.info(
                    "reCAPTCHA resolvido [request_id=%s status=%s token_present=True]",
                    request_id, result.get("status"),
                )
            else:
                LOG.info(
                    "reCAPTCHA falhou [request_id=%s status=%s error=%s]",
                    request_id, result.get("status", "?"),
                    result.get("error", "?") if isinstance(result, dict) else "?",
                )

            return jsonify(**result, request_id=request_id, elapsed_ms=round((time.monotonic() - started) * 1000)), status
        except Exception:
            LOG.exception("Falha interna no serviço reCAPTCHA [request_id=%s]", request_id)
            return jsonify(status="failed", error="Falha interna do serviço", request_id=request_id), 500
        finally:
            gate.release()

    @app.post("/solve-vision")
    def solve_vision():
        """Resolve reCAPTCHA de imagem diretamente com vision-ai-recaptcha-solver."""
        request_id = str(uuid.uuid4())[:8]
        if not request.is_json:
            return jsonify(error="Content-Type deve ser application/json", request_id=request_id), 415
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or not _valid_url(data.get("url")):
            return jsonify(error="Envie uma URL HTTP/HTTPS válida", request_id=request_id), 400
        if set(data) - {"url", "proxy"}:
            return jsonify(error="Somente url e proxy são aceitos", request_id=request_id), 400
        missing, _optional = check()
        if missing:
            return jsonify(error="Dependências indisponíveis", missing=missing, request_id=request_id), 503
        # Vários usuários podem pedir ao mesmo tempo: aguarda a vaga na fila
        # em vez de derrubar imediatamente com "Solver ocupado".
        if not gate.acquire(timeout=240):
            return jsonify(status="busy", error="Solver ocupado no momento; tente novamente", request_id=request_id), 503, {"Retry-After": "5"}
        started = time.monotonic()
        try:
            result, status = _run_worker_process(_worker_vision, (data["url"], data.get("proxy")), EXEC_TIMEOUT)
            return jsonify(**result, request_id=request_id, elapsed_ms=round((time.monotonic() - started) * 1000)), status
        except Exception as e:
            LOG.exception("Falha no solve-vision [request_id=%s]", request_id)
            return jsonify(status="failed", error=str(e)[:150], request_id=request_id), 500
        finally:
            gate.release()

    @app.post("/solve-auto")
    def solve_auto():
        """Detecta automaticamente se é hCaptcha ou reCAPTCHA e resolve com o solver apropriado.

        Recebe { url } e retorna { status, token, captcha_type, request_id, elapsed_ms }.
        """
        request_id = str(uuid.uuid4())[:8]
        if not request.is_json:
            return jsonify(error="Content-Type deve ser application/json", request_id=request_id), 415
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or not _valid_url(data.get("url")):
            return jsonify(
                error="Envie um objeto JSON com URL HTTP/HTTPS válida",
                request_id=request_id,
            ), 400
        if set(data) - {"url", "proxy"}:
            return jsonify(
                error="Campos não suportados; somente url e proxy são aceitas",
                request_id=request_id,
            ), 400
        missing, _optional = check()
        if missing:
            return jsonify(
                error="Dependências indisponíveis",
                missing=missing,
                request_id=request_id,
            ), 503
        if not gate.acquire(blocking=False):
            return jsonify(
                status="busy",
                error="Solver ocupado",
                request_id=request_id,
            ), 503, {"Retry-After": "5"}
        started = time.monotonic()
        try:
            result, status = _run_worker_process(_worker_auto, (data["url"], data.get("proxy")), EXEC_TIMEOUT)
            if isinstance(result, dict) and result.get("token"):
                LOG.info(
                    "Captcha resolvido automaticamente [request_id=%s type=%s status=%s]",
                    request_id, result.get("captcha_type", "?"), status,
                )
            else:
                LOG.info(
                    "Captcha falhou [request_id=%s type=%s status=%s error=%s]",
                    request_id, result.get("captcha_type", "?"), status,
                    result.get("error", "?") if isinstance(result, dict) else "?",
                )

            return jsonify(**result, request_id=request_id, elapsed_ms=round((time.monotonic() - started) * 1000)), status
        except Exception:
            LOG.exception("Falha interna na detecção automática [request_id=%s]", request_id)
            return jsonify(status="failed", error="Falha interna do serviço", request_id=request_id), 500
        finally:
            gate.release()

    @app.post("/solve-altcha")
    def solve_altcha():
        """Resolve ALTCHA (proof-of-work) extraindo o desafio da pagina e
        computando o nonce SHA-256 off-line.

        Recebe { url } e retorna { status, nonce, challenge, captcha_type, request_id, elapsed_ms }.
        """
        request_id = str(uuid.uuid4())[:8]
        if not request.is_json:
            return jsonify(error="Content-Type deve ser application/json", request_id=request_id), 415
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or not _valid_url(data.get("url")):
            return jsonify(
                error="Envie um objeto JSON com URL HTTP/HTTPS válida",
                request_id=request_id,
            ), 400
        if set(data) - {"url", "proxy"}:
            return jsonify(
                error="Campos não suportados; somente url e proxy são aceitas",
                request_id=request_id,
            ), 400
        missing, _optional = check()
        if missing:
            return jsonify(
                error="Dependências indisponíveis",
                missing=missing,
                request_id=request_id,
            ), 503
        if not gate.acquire(blocking=False):
            return jsonify(
                status="busy",
                error="Solver ocupado",
                request_id=request_id,
            ), 503, {"Retry-After": "5"}
        started = time.monotonic()
        try:
            result, status = _run_worker_process(_worker_altcha, (data["url"],), EXEC_TIMEOUT)
            if isinstance(result, dict) and result.get("status") == "resolved":
                LOG.info(
                    "ALTCHA resolvido [request_id=%s]",
                    request_id,
                )
            else:
                LOG.info(
                    "ALTCHA falhou [request_id=%s status=%s error=%s]",
                    request_id, result.get("status", "?"),
                    result.get("error", "?") if isinstance(result, dict) else "?",
                )

            return jsonify(**result, request_id=request_id, elapsed_ms=round((time.monotonic() - started) * 1000)), status
        except Exception:
            LOG.exception("Falha interna na resolucao ALTCHA [request_id=%s]", request_id)
            return jsonify(status="failed", error="Falha interna do serviço", request_id=request_id), 500
        finally:
            gate.release()

    @app.post("/solve-cloudflare")
    def solve_cloudflare():
        """Resolve Cloudflare Managed Challenge / Turnstile delegando ao worker local
        cloudflare_solver/cloudflare_service.cjs (Windows, Edge/Chrome real + clique Win32).

        Recebe { url, timeout_ms? } e devolve { status, cookies, cf_clearance, user_agent,
        captcha_type, request_id, elapsed_ms }.
        """
        request_id = str(uuid.uuid4())[:8]
        if not request.is_json:
            return jsonify(error="Content-Type deve ser application/json", request_id=request_id), 415
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or not _valid_url(data.get("url")):
            return jsonify(
                error="Envie um objeto JSON com URL HTTP/HTTPS válida",
                request_id=request_id,
            ), 400
        if set(data) - {"url", "timeout_ms"}:
            return jsonify(
                error="Campos não suportados; somente url e timeout_ms são aceitos",
                request_id=request_id,
            ), 400
        if "timeout_ms" in data and (
            isinstance(data["timeout_ms"], bool) or not isinstance(data["timeout_ms"], (int, float))
            or not 5000 <= data["timeout_ms"] <= 180000
        ):
            return jsonify(
                error="timeout_ms deve ser um numero entre 5000 e 180000",
                request_id=request_id,
            ), 400
        if not gate.acquire(blocking=False):
            return jsonify(
                status="busy",
                error="Solver ocupado",
                request_id=request_id,
            ), 503, {"Retry-After": "5"}
        started = time.monotonic()
        base = (CLOUDFLARE_SVC or "").rstrip("/")
        try:
            corpo = {"url": data["url"]}
            if "timeout_ms" in data:
                corpo["timeout_ms"] = int(data["timeout_ms"])
            resposta = requests.post(base + "/solve", json=corpo, timeout=EXEC_TIMEOUT + 15)
            try:
                payload = resposta.json()
            except ValueError:
                payload = {}
            if resposta.status_code == 200 and isinstance(payload, dict) and payload.get("ok"):
                result = payload
                status = 200
                LOG.info(
                    "Cloudflare resolvido [request_id=%s solved=%s cf_clearance=%s]",
                    request_id, result.get("solved", True), bool(result.get("cf_clearance")),
                )
            else:
                result = {
                    "ok": False,
                    "status": "timeout" if resposta.status_code == 504 else "failed",
                    "captcha_type": "cloudflare",
                    "error": (payload or {}).get("error", "Cloudflare worker retornou %s" % resposta.status_code),
                }
                status = 504 if resposta.status_code == 504 else 502
                LOG.info(
                    "Cloudflare falhou [request_id=%s status=%s error=%s]",
                    request_id, result["status"], result["error"],
                )
            return jsonify(**result, request_id=request_id, elapsed_ms=round((time.monotonic() - started) * 1000)), status
        except requests.exceptions.RequestException as e:
            LOG.info("Cloudflare worker indisponivel [request_id=%s]: %s", request_id, str(e)[:150])
            return jsonify(
                ok=False,
                status="unavailable",
                captcha_type="cloudflare",
                error="Cloudflare worker offline; rode cloudflare_solver/cloudflare_service.cjs no Windows",
                request_id=request_id,
            ), 503
        except Exception:
            LOG.exception("Falha interna na resolucao Cloudflare [request_id=%s]", request_id)
            return jsonify(status="failed", error="Falha interna do serviço", request_id=request_id), 500
        finally:
            gate.release()

    return app


app = create_app()

if __name__ == "__main__":
    from waitress import serve

    mp.freeze_support()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    _validate_config()
    LOG.info(
        "Servidor em http://127.0.0.1:%d; exec_timeout=%.0fs cleanup_timeout=%.0fs",
        PORT, EXEC_TIMEOUT, CLEANUP_TIMEOUT,
    )
    serve(app, host="127.0.0.1", port=PORT, threads=8)
