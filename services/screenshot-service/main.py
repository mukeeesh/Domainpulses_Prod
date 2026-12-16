"""
DomainPulses SSRF-Protected Screenshot Capture Service (FastAPI + Playwright).

Captures screenshots of public monitored domains when downtime is detected,
while strictly blocking private, loopback, link-local, metadata, and
non-HTTP(S) destinations across both initial URLs and redirects/subresources.
"""

from __future__ import annotations

import asyncio
import base64
from datetime import datetime, timezone
import hmac
import ipaddress
import os
import socket
from urllib.parse import urlparse

from fastapi import Depends, FastAPI, Header, HTTPException
from playwright.async_api import async_playwright
from pydantic import BaseModel

app = FastAPI(title="DomainPulses Screenshot Service", version="1.0.0")

API_SECRET = os.getenv("SCREENSHOT_API_KEY", "").strip()
NAV_TIMEOUT_MS = int(os.getenv("SCREENSHOT_TIMEOUT_MS", "12000"))
MAX_SCREENSHOT_BYTES = 5 * 1024 * 1024  # 5 MiB limit matching storage bucket
CAPTURE_SEMAPHORE = asyncio.Semaphore(int(os.getenv("SCREENSHOT_MAX_CONCURRENCY", "4")))

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata",
    "169.254.169.254",
    "100.100.100.200",
}

CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


class CaptureRequest(BaseModel):
    url: str
    domain_name: str
    incident_ref: str
    capture_error_page: bool = True


class CaptureResponse(BaseModel):
    captured: bool
    status: str  # "captured" | "error_page_captured" | "failed"
    mime_type: str | None = None
    image_base64: str | None = None
    http_status: int | None = None
    final_url: str | None = None
    captured_at: str
    error: str | None = None


def is_blocked_ip(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True
    if ip.version == 4 and ip in CGNAT_NET:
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
    host = (parsed.hostname or "").strip().lower()
    if not host or "." not in host:
        raise ValueError("Invalid target hostname.")
    if host in BLOCKED_HOSTNAMES or host.endswith(".local") or host.endswith(".internal") or host.endswith(".localhost"):
        raise ValueError("Access to local or metadata hostnames is blocked.")

    try:
        # Direct IP literal check
        if is_blocked_ip(host):
            raise ValueError("Direct private or loopback IP addresses are blocked.")
    except ValueError as err:
        if "blocked" in str(err):
            raise
        # Resolve DNS and inspect all returned addresses
        try:
            infos = socket.getaddrinfo(host, None)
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


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


async def _render_once(target_url: str, req: CaptureRequest, now_iso: str) -> CaptureResponse:
    async with async_playwright() as p:
        browser = await p.chromium.launch(
            headless=True,
            args=[
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--disable-gpu",
                "--disable-extensions",
            ],
        )
        context = await browser.new_context(
            viewport={"width": 1280, "height": 720},
            ignore_https_errors=True,
            java_script_enabled=True,
            user_agent="DomainPulsesMonitor/1.0 (+https://domainpulses.com)",
        )
        page = await context.new_page()

        async def route_guard(route):
            try:
                validate_public_url(route.request.url)
                await route.continue_()
            except ValueError:
                await route.abort("blockedbyclient")

        await page.route("**/*", route_guard)

        http_status: int | None = None
        nav_error: str | None = None
        try:
            response = await page.goto(target_url, wait_until="domcontentloaded", timeout=NAV_TIMEOUT_MS)
            http_status = response.status if response else None
            await page.wait_for_timeout(1200)
        except Exception as exc:  # noqa: BLE001
            nav_error = str(exc)[:300]

        # Re-validate final URL after any redirects before taking screenshot
        final_url = page.url or target_url
        if final_url.startswith("http"):
            try:
                validate_public_url(final_url)
            except ValueError as ssrf_err:
                await browser.close()
                return CaptureResponse(
                    captured=False,
                    status="failed",
                    captured_at=now_iso,
                    error=f"Redirect destination blocked: {ssrf_err}",
                )

        if nav_error and not req.capture_error_page and (http_status is None):
            await browser.close()
            return CaptureResponse(
                captured=False,
                status="failed",
                http_status=http_status,
                final_url=final_url,
                captured_at=datetime.now(timezone.utc).isoformat(),
                error=nav_error,
            )

        png_bytes = await page.screenshot(type="png", full_page=False)
        await browser.close()
        if len(png_bytes) > MAX_SCREENSHOT_BYTES:
            return CaptureResponse(
                captured=False,
                status="failed",
                http_status=http_status,
                final_url=final_url,
                captured_at=datetime.now(timezone.utc).isoformat(),
                error=f"Screenshot exceeded 5 MiB size limit ({len(png_bytes)} bytes).",
            )

        encoded = base64.b64encode(png_bytes).decode("ascii")
        is_error_render = nav_error is not None or (http_status is not None and http_status >= 400)
        return CaptureResponse(
            captured=True,
            status="error_page_captured" if is_error_render else "captured",
            mime_type="image/png",
            image_base64=encoded,
            http_status=http_status,
            final_url=final_url,
            captured_at=datetime.now(timezone.utc).isoformat(),
            error=nav_error,
        )


@app.post("/capture", response_model=CaptureResponse, dependencies=[Depends(require_secret)])
async def capture(req: CaptureRequest) -> CaptureResponse:
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        target_url = validate_public_url(req.url)
    except ValueError as err:
        return CaptureResponse(
            captured=False,
            status="failed",
            captured_at=now_iso,
            error=f"SSRF check blocked target URL: {err}",
        )

    try:
        async with CAPTURE_SEMAPHORE:
            return await _render_once(target_url, req, now_iso)
    except Exception as exc:  # noqa: BLE001
        return CaptureResponse(
            captured=False,
            status="failed",
            captured_at=datetime.now(timezone.utc).isoformat(),
            error=f"Browser capture error: {str(exc)[:300]}",
        )
