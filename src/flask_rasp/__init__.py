"""flask-rasp: RASP for Flask, by EyalSec.

    from flask import Flask
    from flask_rasp import RASP

    app = Flask(__name__)
    RASP(app)                      # report
    # app.config["RASP_MODE"] = "block" before RASP(app) to block

Every shell command, ``eval``/``exec`` of a string, pickle load and outbound
connection a request makes is reported with the request that caused it.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from flask import Flask, g, jsonify, request

from ._core import (CATEGORIES, DEFAULT_BLOCK, GuardBlocked, RASPEngine, RequestContext,
                    Settings, current_request)

__version__ = "0.1.0"
__all__ = ["RASP", "CATEGORIES", "DEFAULT_BLOCK", "GuardBlocked", "RequestContext",
           "Settings", "current_request", "__version__"]


class RASP:
    """Runtime application self-protection for a Flask app.

    Options may be passed as keyword arguments (``mode="block"``), set in
    ``app.config`` (``RASP_MODE``) or in the environment (``RASP_MODE``), in
    that order of precedence: ``mode``, ``block``, ``report``,
    ``allow_commands``, ``allow_hosts``, ``block_status``,
    ``request_id_header``, ``log_file``, ``on_request``, ``on_record``,
    ``block_outside_requests``, ``include_libraries``.
    """

    def __init__(self, app: Optional[Flask] = None, **options: Any):
        self.options = options
        self.engine: Optional[RASPEngine] = None
        if app is not None:
            self.init_app(app)

    def init_app(self, app: Flask) -> None:
        self.engine = RASPEngine(Settings.resolve(self.options, app.config))
        self.engine.install()
        app.extensions["rasp"] = self
        if self.engine.settings.mode == "off":
            return
        app.before_request(self._before)
        app.after_request(self._after)
        app.teardown_request(self._teardown)
        app.register_error_handler(GuardBlocked, self._blocked)

    @property
    def settings(self) -> Settings:
        return self.engine.settings

    def _before(self) -> None:
        header = self.settings.request_id_header
        rid = request.headers.get(header) if header else None
        ctx, token = self.engine.begin(request.method, request.path, request.remote_addr, rid)
        g._rasp = (ctx, token)

    def _after(self, response):
        held = g.get("_rasp")
        if held is not None:
            held[0].status = response.status_code
        return response

    def _teardown(self, exc) -> None:
        held = g.pop("_rasp", None)
        if held is not None:
            ctx, token = held
            if exc is not None and ctx.status is None:
                ctx.status = 500
            self.engine.end(ctx, token)

    def _blocked(self, exc: GuardBlocked):
        ctx = current_request()
        rid = ctx.request_id if ctx is not None else ""
        body: Dict[str, Any] = {"detail": "Blocked by runtime protection.", "request_id": rid}
        status = self.settings.block_status
        if request.accept_mimetypes.best == "application/json" or request.is_json:
            return jsonify(body), status
        return (f"{body['detail']} Request ID: {rid}\n", status,
                {"Content-Type": "text/plain; charset=utf-8"})
