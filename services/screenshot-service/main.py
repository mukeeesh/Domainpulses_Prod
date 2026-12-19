"""
DomainPulses Self-Hosted SSRF-Protected Screenshot Service (FastAPI + Playwright).

Primary screenshot engine for confirmed domain outage and recovery evidence.
Security model:
- Runs headless Chromium as a non-root user with sandbox enabled by default.
- Validates protocols (HTTP/HTTPS only), embedded credentials, blocked hosts,
  and resolved DNS IPs on initial URLs, redirects, and browser subresources.
- Protects against DNS rebinding via fresh resolution + route-level checks.
- Enforces strict timeouts, concurrency semaphore, payload size limit, and
  guaranteed browser/context cleanup in `try/finally`.
- Supports PNG/JPEG, viewport and full-page captures, and bounded retries.
"""

from __future__ import annotations

import asyncio
import base64
from datetime import datetime, timezone
import hmac
import ipaddress
import logging
import os
import socket
import time
from typing import Literal
from urllib.parse import urlparse

from fastapi import Depends, FastAPI, Header, HTTPException
from playwright.async_api import async_playwright
from pydantic import BaseModel, Field

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s [screenshot-service] %(message)s",
)
logger = logging.getLogger("screenshot-service")

app = FastAPI(title="DomainPulses Screenshot Service", version="2.0.0")

API_SECRET = os.getenv("SCREENSHOT_API_KEY", "").strip()
NAV_TIMEOUT_MS = max(3000, min(30000, int(os.getenv("SCREENSHOT_TIMEOUT_MS", "15000"))))
MAX_RETRIES = max(0, min(3, int(os.getenv("SCREENSHOT_MAX_RETRIES", "1"))))
MAX_CONCURRENCY = max(1, min(16, int(os.getenv("SCREENSHOT_MAX_CONCURRENCY", "4"))))
MAX_RESPONSE_BYTES = max(1024 * 1024, min(25 * 1024 * 1024, int(os.getenv("SCREENSHOT_MAX_RESPONSE_BYTES", str(10 * 1024 * 1024)))))
MAX_SCREENSHOT_BYTES = 5 * 1024 * 1024  # 5 MiB limit matching private Supabase bucket
USE_NO_SANDBOX = os.getenv("PLAYWRIGHT_NO_SANDBOX", "0").strip() == "1"
ALLOW_INSECURE_CERTS = os.getenv("SCREENSHOT_IGNORE_HTTPS_ERRORS", "1").strip() == "1"

CAPTURE_SEMAPHORE = asyncio.Semaphore(MAX_CONCURRENCY)
_active_captures = 0
_total_captures = 0
_failed_captures = 0
_state_lock = asyncio.Lock()

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "instance-data",
    "169.254.169.254",
    "100.100.100.200",
    "fd00:ec2::254",
}

CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
BENCHMARK_NET = ipaddress.ip_network("198.18.0.0/15")


class CaptureRequest(BaseModel):
    url: str
    domain_name: str = Field(default="test.local", max_length=255)
    incident_ref: str = Field(default="TEST", max_length=128)
    format: Literal["png", "jpeg"] = "png"
    quality: int = Field(default=85, ge=20, le=95)
    viewport_width: int = Field(default=1280, ge=320, le=1920)
    viewport_height: int = Field(default=720, ge=240, le=1440)
    full_page: bool = False
    capture_error_page: bool = True
    timeout_ms: int | None = Field(default=None, ge=3000, le=30000)


class CaptureResponse(BaseModel):
    captured: bool
    status: str  # "captured" | "error_page_captured" | "failed"
    provider: str = "playwright"
    format: str = "png"
    mime_type: str | None = None
    image_base64: str | None = None
    size_bytes: int | None = None
    duration_ms: int | None = None
    http_status: int | None = None
    final_url: str | None = None
    captured_at: str
    error: str | None = None


def is_blocked_ip(ip_str: str) -> bool:
    clean = ip_str.strip().strip("[]")
    ip = ipaddress.ip_address(clean)
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True
    if ip.version == 4 and (ip in CGNAT_NET or ip in BENCHMARK_NET):
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return is_blocked_ip(str(ip.ipv4_mapped))
    return False


def validate_public_url(raw_url: str) -> str:
    parsed = urlparse(raw_url.strip())
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS URLs are permitted.")
    if parsed.username or parsed.password:
        raise ValueError("URLs containing embedded credentials are blocked.")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError("Invalid target hostname.")
    if (
        host in BLOCKED_HOSTNAMES
        or host.endswith(".local")
        or host.endswith(".internal")
        or host.endswith(".localhost")
        or host.endswith(".home.arpa")
    ):
        raise ValueError("Access to local or metadata hostnames is blocked.")

    # Attempt direct IP parsing (catches IPv4, IPv6, and normalized literals)
    try:
        if is_blocked_ip(host):
            raise ValueError("Direct private, loopback, or metadata IP addresses are blocked.")
        return parsed.geturl()
    except ValueError as err:
        if "blocked" in str(err).lower():
            raise

    if "." not in host:
        raise ValueError("Single-label hostnames are blocked.")

    # Fresh DNS resolution guards against private records and DNS rebinding
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), proto=socket.IPPROTO_TCP)
    except socket.gaierror as dns_err:
        raise ValueError(f"DNS resolution failed for {host}: {dns_err}") from dns_err

    if not infos:
        raise ValueError(f"No DNS records returned for {host}.")

    for info in infos:
        addr = info[4][0]
        if is_blocked_ip(addr):
            raise ValueError(f"Target host {host} resolved to a blocked internal IP ({addr}).")

    return parsed.geturl()


def require_secret(x_screenshot_secret: str | None = Header(default=None)) -> None:
    if not API_SECRET:
        raise HTTPException(status_code=503, detail="SCREENSHOT_API_KEY not configured on screenshot service.")
    if not x_screenshot_secret or not hmac.compare_digest(x_screenshot_secret, API_SECRET):
        raise HTTPException(status_code=401, detail="Invalid screenshot service credentials.")


async def _check_browser_available() -> tuple[bool, str | None]:
    try:
        async with async_playwright() as p:
            exe = p.chromium.executable_path
            exists = bool(exe and os.path.exists(exe))
            return exists, None if exists else "Chromium binary not found at Playwright executable path."
    except Exception as exc:  # noqa: BLE001
        return False, str(exc)[:200]


@app.get("/health")
async def health() -> dict[str, object]:
    browser_ok, browser_err = await _check_browser_available()
    return {
        "status": "ok" if browser_ok else "degraded",
        "provider": "playwright",
        "browser_available": browser_ok,
        "browser_error": browser_err,
        "sandbox_enabled": not USE_NO_SANDBOX,
        "max_concurrency": MAX_CONCURRENCY,
        "active_captures": _active_captures,
        "total_captures": _total_captures,
        "failed_captures": _failed_captures,
        "auth_configured": bool(API_SECRET),
    }


def _launch_args() -> list[str]:
    args = [
        "--disable-dev-shm-usage",
        "--disable-gpu",
        "--disable-extensions",
        "--disable-background-networking",
        "--disable-default-apps",
        "--disable-sync",
        "--no-first-run",
        "--disable-file-system",
    ]
    if USE_NO_SANDBOX:
        args.append("--no-sandbox")
    return args


async def _render_once(target_url: str, req: CaptureRequest, start_ms: float) -> CaptureResponse:
    timeout_ms = req.timeout_ms or NAV_TIMEOUT_MS
    browser = None
    context = None
    try:
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True, args=_launch_args())
            context = await browser.new_context(
                viewport={"width": req.viewport_width, "height": req.viewport_height},
                ignore_https_errors=ALLOW_INSECURE_CERTS,
                java_script_enabled=True,
                accept_downloads=False,
                user_agent="DomainPulsesMonitor/2.0 (+https://domainpulses.com)",
            )
            page = await context.new_page()
            page.set_default_timeout(timeout_ms)

            # Enforce SSRF guard on initial requests, redirects, and subresources
            async def route_guard(route):
                req_url = route.request.url
                if req_url.startswith(("about:blank", "blob:", "data:image/")):
                    await route.continue_()
                    return
                if not req_url.startswith(("http://", "https://")):
                    await route.abort("blockedbyclient")
                    return
                try:
                    validate_public_url(req_url)
                    await route.continue_()
                except ValueError:
                    await route.abort("blockedbyclient")

            await page.route("**/*", route_guard)

            # Enforce cumulative response size cap against memory exhaustion
            bytes_seen = 0

            async def track_response(response):
                nonlocal bytes_seen
                try:
                    cl = response.headers.get("content-length")
                    if cl and cl.isdigit():
                        bytes_seen += int(cl)
                except Exception:  # noqa: BLE001
                    return

            page.on("response", track_response)

            http_status: int | None = None
            nav_error: str | None = None
            try:
                response = await page.goto(target_url, wait_until="domcontentloaded", timeout=timeout_ms)
                http_status = response.status if response else None
                await page.wait_for_timeout(1200)
                if bytes_seen > MAX_RESPONSE_BYTES:
                    nav_error = f"Page resource size exceeded {MAX_RESPONSE_BYTES} byte limit."
            except Exception as exc:  # noqa: BLE001
                nav_error = str(exc)[:300]

            # Re-validate final URL post-redirect to guard against redirect SSRF & DNS rebinding
            final_url = page.url or target_url
            if final_url.startswith(("http://", "https://")):
                try:
                    validate_public_url(final_url)
                except ValueError as ssrf_err:
                    return CaptureResponse(
                        captured=False,
                        status="failed",
                        format=req.format,
                        duration_ms=int((time.monotonic() - start_ms) * 1000),
                        captured_at=datetime.now(timezone.utc).isoformat(),
                        error=f"Redirect destination blocked: {ssrf_err}",
                    )

            if nav_error and not req.capture_error_page and http_status is None:
                return CaptureResponse(
                    captured=False,
                    status="failed",
                    format=req.format,
                    duration_ms=int((time.monotonic() - start_ms) * 1000),
                    http_status=http_status,
                    final_url=final_url,
                    captured_at=datetime.now(timezone.utc).isoformat(),
                    error=nav_error,
                )

            screenshot_kwargs: dict[str, object] = {
                "type": req.format,
                "full_page": req.full_page,
                "timeout": timeout_ms,
            }
            if req.format == "jpeg":
                screenshot_kwargs["quality"] = req.quality

            image_bytes = await page.screenshot(**screenshot_kwargs)
            if len(image_bytes) > MAX_SCREENSHOT_BYTES:
                return CaptureResponse(
                    captured=False,
                    status="failed",
                    format=req.format,
                    duration_ms=int((time.monotonic() - start_ms) * 1000),
                    http_status=http_status,
                    final_url=final_url,
                    captured_at=datetime.now(timezone.utc).isoformat(),
                    error=f"Screenshot exceeded 5 MiB size limit ({len(image_bytes)} bytes).",
                )

            encoded = base64.b64encode(image_bytes).decode("ascii")
            mime_type = "image/jpeg" if req.format == "jpeg" else "image/png"
            is_error_render = nav_error is not None or (http_status is not None and http_status >= 400)
            return CaptureResponse(
                captured=True,
                status="error_page_captured" if is_error_render else "captured",
                format=req.format,
                mime_type=mime_type,
                image_base64=encoded,
                size_bytes=len(image_bytes),
                duration_ms=int((time.monotonic() - start_ms) * 1000),
                http_status=http_status,
                final_url=final_url,
                captured_at=datetime.now(timezone.utc).isoformat(),
                error=nav_error,
            )
    finally:
        if context is not None:
            try:
                await context.close()
            except Exception:  # noqa: BLE001
                pass
        if browser is not None:
            try:
                await browser.close()
            except Exception:  # noqa: BLE001
                pass


@app.post("/capture", response_model=CaptureResponse, dependencies=[Depends(require_secret)])
async def capture(req: CaptureRequest) -> CaptureResponse:
    global _active_captures, _total_captures, _failed_captures
    start_ms = time.monotonic()
    now_iso = datetime.now(timezone.utc).isoformat()

    try:
        target_url = validate_public_url(req.url)
    except ValueError as err:
        logger.warning("SSRF blocked url=%s incident=%s reason=%s", req.url, req.incident_ref, err)
        return CaptureResponse(
            captured=False,
            status="failed",
            format=req.format,
            duration_ms=int((time.monotonic() - start_ms) * 1000),
            captured_at=now_iso,
            error=f"SSRF check blocked target URL: {err}",
        )

    last_error: str | None = None
    async with CAPTURE_SEMAPHORE:
        async with _state_lock:
            _active_captures += 1
        try:
            for attempt in range(MAX_RETRIES + 1):
                try:
                    result = await _render_once(target_url, req, start_ms)
                    if result.captured or (result.error and "blocked" in result.error.lower()):
                        async with _state_lock:
                            _total_captures += 1
                            if not result.captured:
                                _failed_captures += 1
                        logger.info(
                            "capture incident=%s domain=%s status=%s format=%s full_page=%s bytes=%s duration_ms=%s",
                            req.incident_ref,
                            req.domain_name,
                            result.status,
                            result.format,
                            req.full_page,
                            result.size_bytes,
                            result.duration_ms,
                        )
                        return result
                    last_error = result.error
                except Exception as exc:  # noqa: BLE001
                    last_error = f"Browser capture error: {str(exc)[:300]}"
                if attempt < MAX_RETRIES:
                    await asyncio.sleep(0.8)

            async with _state_lock:
                _total_captures += 1
                _failed_captures += 1
            return CaptureResponse(
                captured=False,
                status="failed",
                format=req.format,
                duration_ms=int((time.monotonic() - start_ms) * 1000),
                captured_at=datetime.now(timezone.utc).isoformat(),
                error=last_error or "Playwright capture failed after retries.",
            )
        finally:
            async with _state_lock:
                _active_captures = max(0, _active_captures - 1)
