from __future__ import annotations

import atexit
import ipaddress
import json
import os
import re
import socket
import threading
import time
import urllib.parse
import urllib.request
import weakref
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
    guard_key: str = field(default_factory=lambda: os.environ.get("ROOKPHASE_GUARD_KEY", "").strip())
    ingest_url: str = "https://app.rookphase.com/api/v1/guard/ingest"
    flush_interval_s: float = 15.0
    heartbeat_interval_s: float = 60.0
    reversible_tokenization: bool = False  # Phase 3.2 default: false
    sender: Callable[[dict[str, Any]], None] | None = None


@dataclass
class GuardDecision:
    allowed: bool
    action: str  # "allow" | "block" | "monitor"
    category: str = ""
    reason: str = ""
    redacted_text: str = ""
    eval_latency_us: int = 0


class RookPhaseGuard:
    """100% locally blocking, fail-open RASP & AI/MCP firewall (<1ms p99)."""

    def __init__(self, config: GuardConfig | None = None) -> None:
        self.config = config or GuardConfig()
        self._lock = threading.Lock()
        self._cv = threading.Condition(self._lock)
        self._queue: list[dict[str, Any]] = []
        self._stopped = False
        self._worker: threading.Thread | None = None

        if self.config.guard_key:
            self._worker = threading.Thread(target=self._run_worker, name="rookphase-guard", daemon=True)
            self._worker.start()
            ref = weakref.ref(self)

            def _cleanup() -> None:
                inst = ref()
                if inst is not None:
                    inst.close()

            atexit.register(_cleanup)

    def inspect_request(self, route: str, payload: str) -> GuardDecision:
        start_ns = time.perf_counter_ns()
        for cat, rx in (("sqli", _SQLI_RE), ("cmdi", _CMDI_RE), ("path_traversal", _PATH_RE)):
            if rx.search(payload or ""):
                lat_us = max(1, (time.perf_counter_ns() - start_ns) // 1000)
                return self._decide(cat, f"{cat} pattern blocked on {route}", route, lat_us)
        return GuardDecision(allowed=True, action="allow")

    def inspect_prompt(self, prompt: str) -> GuardDecision:
        start_ns = time.perf_counter_ns()
        redacted = self.redact_pii(prompt or "")
        if _PROMPT_INJ_RE.search(prompt or ""):
            lat_us = max(1, (time.perf_counter_ns() - start_ns) // 1000)
            dec = self._decide("ai_injection", "Prompt injection attempt blocked", "ai/prompt", lat_us)
            dec.redacted_text = redacted
            return dec
        return GuardDecision(allowed=True, action="allow", redacted_text=redacted)

    def redact_pii(self, text: str) -> str:
        out = text
        for rx, repl in _PII_PATTERNS:
            out = rx.sub(repl, out)
        return out

    def check_ssrf_host(self, host: str) -> GuardDecision:
        start_ns = time.perf_counter_ns()
        try:
            infos = socket.getaddrinfo(host, None)
            for info in infos:
                ip = ipaddress.ip_address(info[4][0])
                if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast:
                    lat_us = max(1, (time.perf_counter_ns() - start_ns) // 1000)
                    return self._decide("ssrf", f"Blocked private/metadata IP {ip} for {host}", host, lat_us)
        except OSError:
            return GuardDecision(allowed=True, action="allow")
        return GuardDecision(allowed=True, action="allow")

    def flush(self) -> None:
        if not self.config.guard_key:
            return
        with self._lock:
            if not self._queue:
                return
            batch = self._queue[:100]
            self._queue = self._queue[100:]
        self._send_batch(batch)

    def flush_async(self) -> None:
        if not self.config.guard_key:
            return
        threading.Thread(target=self.flush, daemon=True).start()

    def close(self, timeout: float = 2.0) -> None:
        with self._cv:
            self._stopped = True
            self._cv.notify_all()
        if self._worker is not None and self._worker.is_alive():
            self._worker.join(timeout=timeout)
        self.flush()

    def _heartbeat_event(self, route: str) -> dict[str, Any]:
        return {
            "service": self.config.service,
            "sdk_runtime": "guard-python",
            "mode": "rasp",
            "category": "heartbeat",
            "symbol_or_route": route,
            "total_requests": 0,
            "symbol_executions": 0,
            "sink_taint_hits": 0,
            "eval_latency_us": 0,
        }

    def _run_worker(self) -> None:
        # Immediate startup liveness ping so Connected services updates immediately.
        self._send_batch([self._heartbeat_event("startup")])

        flush_iv = max(0.05, float(self.config.flush_interval_s))
        hb_iv = max(0.1, float(self.config.heartbeat_interval_s))
        now = time.monotonic()
        next_flush = now + flush_iv
        next_hb = now + hb_iv

        while True:
            batch: list[dict[str, Any]] = []
            send_hb = False
            should_exit = False
            with self._cv:
                while not self._stopped:
                    now = time.monotonic()
                    if now >= next_flush or now >= next_hb or len(self._queue) >= 50:
                        break
                    wait_s = min(next_flush - now, next_hb - now)
                    self._cv.wait(timeout=max(0.01, wait_s))
                now = time.monotonic()
                if now >= next_hb and not self._stopped:
                    send_hb = True
                    next_hb = now + hb_iv
                if self._queue and (self._stopped or now >= next_flush or len(self._queue) >= 50):
                    batch = self._queue[:100]
                    self._queue = self._queue[100:]
                    next_flush = now + flush_iv
                elif now >= next_flush:
                    next_flush = now + flush_iv
                should_exit = self._stopped and not self._queue

            if send_hb:
                self._send_batch([self._heartbeat_event("heartbeat")])
            if batch:
                self._send_batch(batch)
            if should_exit:
                break

    def _send_batch(self, events: list[dict[str, Any]]) -> None:
        if not self.config.guard_key or not events:
            return
        payload = {"events": events}
        try:
            if self.config.sender is not None:
                self.config.sender(payload)
                return
            body = json.dumps(payload).encode("utf-8")
            req = urllib.request.Request(
                self.config.ingest_url,
                data=body,
                headers={"Content-Type": "application/json", "X-RookPhase-Guard-Key": self.config.guard_key},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=2):
                pass
        except Exception:
            # Strict fail-open invariant: telemetry failure never affects customer app
            pass

    def _decide(self, category: str, reason: str, route: str, latency_us: int) -> GuardDecision:
        blocked = self.config.mode.lower() == "block"
        with self._cv:
            if len(self._queue) < 500:
                self._queue.append({
                    "service": self.config.service,
                    "sdk_runtime": "guard-python",
                    "mode": "rasp",
                    "symbol_or_route": route,
                    "category": category,
                    "sink_taint_hits": 1,
                    "symbol_executions": 1,
                    "blocked": blocked,
                    "eval_latency_us": latency_us,
                    "redacted_snippet": reason[:160],
                })
        return GuardDecision(
            allowed=not blocked,
            action="block" if blocked else "monitor",
            category=category,
            reason=reason,
            eval_latency_us=latency_us,
        )


def _lenient_decode(raw: str) -> str:
    cur = raw
    for _ in range(2):
        nxt = urllib.parse.unquote_plus(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


class ASGIGuardMiddleware:
    """Zero-dependency ASGI middleware for FastAPI / Starlette / Litestar."""

    def __init__(self, app: Callable[..., Awaitable[Any]], guard: RookPhaseGuard) -> None:
        self.app = app
        self.guard = guard

    async def __call__(self, scope: dict[str, Any], receive: Callable[..., Awaitable[Any]], send: Callable[..., Awaitable[Any]]) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        try:
            method = str(scope.get("method", "GET"))
            path = str(scope.get("path", "/"))
            qs = (scope.get("query_string") or b"").decode("utf-8", errors="ignore")
            raw_target = f"{path}?{qs}" if qs else path
            decoded_target = _lenient_decode(raw_target)
            dec = self.guard.inspect_request(f"{method} {path}", f"{raw_target} {decoded_target}")
            if not dec.allowed:
                body = json.dumps({"error": "blocked_by_rookphase_guard", "category": dec.category}).encode("utf-8")
                await send({"type": "http.response.start", "status": 403, "headers": [(b"content-type", b"application/json")]})
                await send({"type": "http.response.body", "body": body})
                return
        except Exception:
            # Strict fail-open invariant
            pass
        await self.app(scope, receive, send)


class WSGIGuardMiddleware:
    """Zero-dependency WSGI middleware for Flask / Django / Gunicorn."""

    def __init__(self, app: Callable[..., Any], guard: RookPhaseGuard) -> None:
        self.app = app
        self.guard = guard

    def __call__(self, environ: dict[str, Any], start_response: Callable[..., Any]) -> Any:
        try:
            method = str(environ.get("REQUEST_METHOD", "GET"))
            path = str(environ.get("PATH_INFO", "/"))
            qs = str(environ.get("QUERY_STRING", ""))
            raw_target = f"{path}?{qs}" if qs else path
            decoded_target = _lenient_decode(raw_target)
            dec = self.guard.inspect_request(f"{method} {path}", f"{raw_target} {decoded_target}")
            if not dec.allowed:
                body = json.dumps({"error": "blocked_by_rookphase_guard", "category": dec.category}).encode("utf-8")
                start_response(
                    "403 Forbidden",
                    [("Content-Type", "application/json"), ("Content-Length", str(len(body)))],
                )
                return [body]
        except Exception:
            # Strict fail-open invariant
            pass
        return self.app(environ, start_response)
