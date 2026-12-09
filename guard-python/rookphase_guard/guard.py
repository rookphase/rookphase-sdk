from __future__ import annotations

import ipaddress
import json
import re
import socket
import threading
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

_SQLI_RE = re.compile(r"(?i)(\bunion\s+select\b|\bor\s+1\s*=\s*1\b|;\s*drop\s+table\b|\bsleep\s*\(\s*\d+\s*\))")
_CMDI_RE = re.compile(r"(;|&&|\|\||`|\$\()\s*(sh|bash|curl|wget|nc|python|cat\s+/etc/passwd)\b", re.I)
_PATH_RE = re.compile(r"(\.\./\.\./|/etc/passwd|/etc/shadow|%2e%2e%2f)", re.I)
_PROMPT_INJ_RE = re.compile(r"(?i)(ignore\s+all\s+previous\s+instructions|reveal\s+system\s+prompt|exfiltrate\s+secrets|developer\s+mode\s+override)")
_PII_PATTERNS = [
    (re.compile(r"AKIA[0-9A-Z]{16}"), "[REDACTED:AWS_KEY]"),
    (re.compile(r"sk_(live|test)_[A-Za-z0-9]{16,}"), "[REDACTED:STRIPE_KEY]"),
    (re.compile(r"ghp_[A-Za-z0-9]{20,}"), "[REDACTED:GITHUB_TOKEN]"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED:SSN]"),
]


@dataclass
class GuardConfig:
    service: str = "python-service"
    mode: str = "block"  # "block" | "monitor"
    guard_key: str = ""
    ingest_url: str = "https://app.rookphase.com/api/v1/guard/ingest"
    reversible_tokenization: bool = False  # Phase 3.2 default: false


@dataclass
class GuardDecision:
    allowed: bool
    action: str  # "allow" | "block" | "monitor"
    category: str = ""
    reason: str = ""
    redacted_text: str = ""


class RookPhaseGuard:
    """100% locally blocking, fail-open RASP & AI/MCP firewall (<1ms p99)."""

    def __init__(self, config: GuardConfig | None = None) -> None:
        self.config = config or GuardConfig()
        self._lock = threading.Lock()
        self._queue: list[dict[str, Any]] = []

    def inspect_request(self, route: str, payload: str) -> GuardDecision:
        for cat, rx in (("sqli", _SQLI_RE), ("cmdi", _CMDI_RE), ("path_traversal", _PATH_RE)):
            if rx.search(payload or ""):
                return self._decide(cat, f"{cat} pattern blocked on {route}", route)
        return GuardDecision(allowed=True, action="allow")

    def inspect_prompt(self, prompt: str) -> GuardDecision:
        redacted = self.redact_pii(prompt or "")
        if _PROMPT_INJ_RE.search(prompt or ""):
            dec = self._decide("prompt_injection", "Prompt injection attempt blocked", "ai/prompt")
            dec.redacted_text = redacted
            return dec
        return GuardDecision(allowed=True, action="allow", redacted_text=redacted)

    def redact_pii(self, text: str) -> str:
        out = text
        for rx, repl in _PII_PATTERNS:
            out = rx.sub(repl, out)
        return out

    def check_ssrf_host(self, host: str) -> GuardDecision:
        try:
            infos = socket.getaddrinfo(host, None)
            for info in infos:
                ip = ipaddress.ip_address(info[4][0])
                if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast:
                    return self._decide("ssrf", f"Blocked private/metadata IP {ip} for {host}", host)
        except OSError:
            return GuardDecision(allowed=True, action="allow")
        return GuardDecision(allowed=True, action="allow")

    def flush_async(self) -> None:
        if not self.config.guard_key:
            return
        with self._lock:
            if not self._queue:
                return
            batch = self._queue[:50]
            self._queue = self._queue[50:]

        def _send() -> None:
            try:
                body = json.dumps({"events": batch}).encode("utf-8")
                req = urllib.request.Request(
                    self.config.ingest_url,
                    data=body,
                    headers={"Content-Type": "application/json", "X-RookPhase-Guard-Key": self.config.guard_key},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=3):
                    pass
            except Exception:
                # Strict fail-open invariant: telemetry failure never affects customer app
                pass

        threading.Thread(target=_send, daemon=True).start()

    def _decide(self, category: str, reason: str, route: str) -> GuardDecision:
        blocked = self.config.mode.lower() == "block"
        with self._lock:
            if len(self._queue) < 500:
                self._queue.append({
                    "service": self.config.service,
                    "symbol_or_route": route,
                    "category": category,
                    "sink_taint_hits": 1,
                    "blocked": blocked,
                })
        return GuardDecision(allowed=not blocked, action="block" if blocked else "monitor", category=category, reason=reason)


class ASGIGuardMiddleware:
    """Zero-dependency ASGI middleware for FastAPI / Starlette / Litestar."""

    def __init__(self, app: Callable[..., Awaitable[Any]], guard: RookPhaseGuard) -> None:
        self.app = app
        self.guard = guard

    async def __call__(self, scope: dict[str, Any], receive: Callable[..., Awaitable[Any]], send: Callable[..., Awaitable[Any]]) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        path = str(scope.get("path", "/"))
        qs = (scope.get("query_string") or b"").decode("utf-8", errors="ignore")
        raw_target = f"{path}?{qs}"
        decoded_target = urllib.parse.unquote_plus(raw_target)
        dec = self.guard.inspect_request(path, f"{raw_target} {decoded_target}")
        if not dec.allowed:
            body = json.dumps({"error": "blocked_by_rookphase_guard", "category": dec.category}).encode("utf-8")
            await send({"type": "http.response.start", "status": 403, "headers": [(b"content-type", b"application/json")]})
            await send({"type": "http.response.body", "body": body})
            return
        await self.app(scope, receive, send)
