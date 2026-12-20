"""A deliberately unsafe Flask app: each view hands request data to a risky operation."""

import base64
import os
import pickle
import subprocess
import sys

from flask import Flask, jsonify, request

from flask_rasp import RASP, GuardBlocked, current_request


def create_app(config=None, **options):
    app = Flask(__name__)
    app.config["TESTING"] = True
    app.config.update(config or {})

    @app.get("/ping")
    def ping():
        return f"rc={os.system('true ' + request.args.get('host', '127.0.0.1'))}"

    @app.get("/run")
    def run():
        out = subprocess.run([sys.executable, "-c", "print(1)", request.args.get("arg", "x")],
                             capture_output=True)
        return out.stdout

    @app.get("/calc")
    def calc():
        return str(eval(request.args.get("expr", "1+1")))

    @app.post("/load")
    def load():
        return repr(pickle.loads(base64.b64decode(request.get_data())))

    @app.get("/caught")
    def caught():
        try:
            os.system("true")
        except GuardBlocked:
            return "handled"
        return "ran"

    @app.get("/whoami")
    def whoami():
        ctx = current_request()
        return jsonify(request_id=ctx.request_id if ctx else None)

    RASP(app, **options)
    return app
