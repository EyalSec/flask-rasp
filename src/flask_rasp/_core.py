"""Request-scoped policy on top of eyalsec-guard, shared by the framework glue.

eyalsec-guard installs one process-wide audit hook (PEP 578). This module adds
what a web application needs on top of it: the request being handled is kept in
a context variable, every guard record is tagged with it, block mode applies
only while a request is being handled (unless asked otherwise), and a summary
of each request is handed to an optional callback when the request ends.
"""

from __future__ import annotations

import contextvars
import importlib
import json
import logging
import os
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional

import eyalsec_guard
from eyalsec_guard import CATEGORIES, Guard, GuardBlocked

logger = logging.getLogger("flask_rasp")

MODES = ("report", "block", "off")
#: Categories blocked in block mode when none are named. Outbound connections
#: are left to report, since most applications legitimately connect out.
DEFAULT_BLOCK = ("command", "code", "deserialization")

_current: "contextvars.ContextVar[Optional[RequestContext]]" = contextvars.ContextVar(
    "flask_rasp_request", default=None
)


@dataclass
class RequestContext:
    """The request a guard record belongs to."""

    method: str
    path: str
    client: str
    request_id: str
    started: float = field(default_factory=time.time)
    records: List[Dict[str, Any]] = field(default_factory=list)
    blocked: bool = False
    status: Optional[int] = None

    def tag(self) -> Dict[str, Any]:
        return {"method": self.method, "path": self.path,
                "client": self.client, "request_id": self.request_id}

    def summary(self) -> Dict[str, Any]:
        """Plain data describing what this request did."""
        counts: Dict[str, int] = {}
        for r in self.records:
            counts[r["category"]] = counts.get(r["category"], 0) + 1
        return dict(self.tag(), status=self.status, blocked=self.blocked,
                    duration=round(time.time() - self.started, 6),
                    counts=counts, records=list(self.records))


def current_request() -> Optional[RequestContext]:
    """The request being handled in this context, or None."""
    return _current.get()


def _split(value) -> List[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [v.strip() for v in value.split(",") if v.strip()]
    return [str(v).strip() for v in value if str(v).strip()]


def _bool(value) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return bool(value)


def _callable(value) -> Optional[Callable]:
    if value is None or value == "":
        return None
    if callable(value):
        return value
    mod, _, attr = str(value).replace(":", ".").rpartition(".")
    return getattr(importlib.import_module(mod), attr)


@dataclass
class Settings:
    """Resolved configuration. Every field has an ``RASP_<NAME>`` spelling."""

    mode: str = "report"
    report: Optional[List[str]] = None
    block: List[str] = field(default_factory=lambda: list(DEFAULT_BLOCK))
    allow_commands: List[str] = field(default_factory=list)
    allow_hosts: List[str] = field(default_factory=lambda: ["localhost", "127.0.0.1", "::1"])
    block_status: int = 403
    request_id_header: str = "X-Request-ID"
    log_file: Optional[str] = None
    block_outside_requests: bool = False
    include_libraries: bool = False
    on_request: Optional[Callable[[Dict[str, Any]], None]] = None
    on_record: Optional[Callable[[Dict[str, Any]], None]] = None

    @classmethod
    def resolve(cls, options: Optional[Mapping[str, Any]] = None,
                config: Optional[Mapping[str, Any]] = None,
                environ: Optional[Mapping[str, str]] = None) -> "Settings":
        """Build settings from keyword options, then framework config
        (``RASP_MODE`` style keys), then environment variables, then defaults."""
        options = dict(options or {})
        config = config or {}
        environ = os.environ if environ is None else environ
        s = cls()
        for name in s.__dataclass_fields__:
            key = "RASP_" + name.upper()
            if name in options and options[name] is not None:
                raw = options[name]
            elif key in config and config[key] is not None:
                raw = config[key]
            elif key in environ and environ[key] != "":
                raw = environ[key]
            else:
                continue
            setattr(s, name, raw)
        s.mode = str(s.mode).strip().lower()
        if s.mode not in MODES:
            raise ValueError(f"RASP_MODE must be one of {MODES}, not {s.mode!r}")
        s.report = _split(s.report) if s.report is not None else None
        s.block = _split(s.block)
        s.allow_commands = _split(s.allow_commands)
        s.allow_hosts = _split(s.allow_hosts)
        s.block_status = int(s.block_status)
        s.block_outside_requests = _bool(s.block_outside_requests)
        s.include_libraries = _bool(s.include_libraries)
        s.on_request = _callable(s.on_request)
        s.on_record = _callable(s.on_record)
        unknown = (set(s.report or ()) | set(s.block)) - set(CATEGORIES) - {"all"}
        if unknown:
            raise ValueError(f"unknown RASP categories {sorted(unknown)}; known: {list(CATEGORIES)}")
        return s


class _RequestScopedBlock:
    """Stands in for Guard.block: a category is blocked only while a request
    is being handled, unless block_outside_requests is set."""

    def __init__(self, categories: Iterable[str], outside: bool):
        self.categories = frozenset(categories)
        self.outside = outside

    def __contains__(self, category) -> bool:
        if category not in self.categories:
            return False
        return self.outside or _current.get() is not None

    def __iter__(self):
        return iter(self.categories)

    def __len__(self) -> int:
        return len(self.categories)

    def __repr__(self) -> str:
        return f"<request-scoped block {sorted(self.categories)}>"


class RASPEngine:
    """Owns the active guard policy and the per-request lifecycle."""

    def __init__(self, settings: Settings):
        self.settings = settings
        self.guard: Optional[Guard] = None
        self._log_lock = threading.Lock()
        self._log = open(settings.log_file, "a", buffering=1, encoding="utf-8") if settings.log_file else None

    # -- install ----------------------------------------------------------
    def install(self) -> Optional[Guard]:
        s = self.settings
        if s.mode == "off":
            if eyalsec_guard.active() is self.guard and self.guard is not None:
                eyalsec_guard.uninstall()
            return None
        block = set(s.block) if s.mode == "block" else set()
        if "all" in block:
            block = set(CATEGORIES)
        report = s.report
        if report is not None and "all" in report:
            report = list(CATEGORIES)
        guard = Guard(report=report, block=block, allow_commands=s.allow_commands,
                      allow_hosts=s.allow_hosts, sink=self._sink,
                      include_libraries=s.include_libraries)
        guard.block = _RequestScopedBlock(block, s.block_outside_requests)
        self.guard = eyalsec_guard.install(guard)
        return self.guard

    # -- records ----------------------------------------------------------
    def _sink(self, ev) -> None:
        ctx = _current.get()
        rec = asdict(ev)
        rec["request"] = ctx.tag() if ctx is not None else None
        if ctx is not None:
            ctx.records.append(rec)
            if ev.blocked:
                ctx.blocked = True
        line = json.dumps(rec, default=str)
        try:
            if ev.blocked:
                logger.error("blocked %s: %s", ev.category, line)
            else:
                logger.warning("%s: %s", ev.category, line)
            if self._log is not None:
                with self._log_lock:
                    self._log.write(line + "\n")
            if self.settings.on_record is not None:
                self.settings.on_record(rec)
        except Exception:  # a reporting failure must never change the app
            pass

    # -- requests ---------------------------------------------------------
    def new_request_id(self, supplied: Optional[str]) -> str:
        if supplied:
            return str(supplied)[:200]
        return uuid.uuid4().hex

    def begin(self, method: str, path: str, client: Optional[str],
              request_id: Optional[str]):
        ctx = RequestContext(method=method or "", path=path or "",
                             client=client or "", request_id=self.new_request_id(request_id))
        return ctx, _current.set(ctx)

    def end(self, ctx: RequestContext, token, status: Optional[int] = None) -> Dict[str, Any]:
        if status is not None:
            ctx.status = status
        try:
            _current.reset(token)
        except ValueError:  # reset from another context: clear instead
            _current.set(None)
        summary = ctx.summary()
        if self.settings.on_request is not None:
            try:
                self.settings.on_request(summary)
            except Exception:
                logger.exception("RASP on_request callback failed")
        return summary


__all__ = ["CATEGORIES", "DEFAULT_BLOCK", "GuardBlocked", "MODES", "RASPEngine",
           "RequestContext", "Settings", "current_request", "logger"]
