# flask-rasp

**Runtime application self-protection (RASP) for Flask.** flask-rasp is an
in-app firewall for what your Flask application does: it reports every shell
command, `eval`/`exec`, pickle load and outbound connection with the request
that caused it, and blocks the ones you do not allow. Those are the operations
behind command injection, code injection, insecure deserialization and SSRF.
One line, no code changes in your views. Pure Python, MIT licensed, by
[EyalSec](https://eyalsec.com).

```bash
pip install flask-rasp
```

```python
from flask import Flask
from flask_rasp import RASP

app = Flask(__name__)
RASP(app, mode="report")   # or mode="block"
```

That is the whole setup. Each record is logged to the `flask_rasp` logger as
one JSON line, tagged with the request:

```json
{"category": "command", "event": "os.system", "detail": "ping -c1 8.8.8.8; id",
 "site": "/srv/app/views.py:42 in ping", "blocked": false,
 "request": {"method": "GET", "path": "/ping", "client": "203.0.113.7", "request_id": "5f0c..."}}
```

`site` is the line of **your** code that led to the operation; `stack` holds
the frames above it, so a dependency that runs a command is named too.

## What it watches

flask-rasp reads Python's audit hooks
([PEP 578](https://peps.python.org/pep-0578/)) and turns them into readable
records, so it sees the operation itself, whichever library performed it.

| Category | Operations |
|----------|------------|
| `command` | `subprocess.*`, `os.system`, `os.exec*`, `os.spawn*`, `os.posix_spawn` |
| `code` | `eval`, `exec`, `compile` of a string from your code |
| `deserialization` | each class a pickle loads, `marshal.loads` |
| `network` | every outbound connection, with the hostname and IP |
| `file` (opt-in) | files opened for writing, removed, renamed, chmod |
| `native` (opt-in) | `ctypes` loading a shared library |

In security terms: `command` is where command injection ends, `code` is code
injection, `deserialization` is insecure deserialization, and `network` is
where SSRF shows up, with an allow-list of hosts the app may contact.

## Report mode and block mode

**Report** (the default) logs records and never changes what the app does.

**Block** stops the operation: it raises `flask_rasp.GuardBlocked` at the line
that tried, inside the view, and the extension answers **403** with the request
ID (JSON when the client accepts JSON). A view that catches `GuardBlocked` can
answer however it likes.

```python
RASP(app, mode="block",
     block=["command", "code", "deserialization"],   # the default
     allow_commands=[r"^git$", r"^ffmpeg$"],          # programs the app may run
     allow_hosts=["localhost", "127.0.0.1", "::1", "*.internal"])  # for "network"
```

Blocking applies while a request is being handled, so startup code and CLI commands
run as usual. Set `block_outside_requests=True` to block everywhere.

## Settings

Pass options to `RASP(app, ...)`, set them in `app.config` (`RASP_MODE`), or
in the environment (`RASP_MODE=block`). Keyword arguments win, then
`app.config`, then the environment. The table lists the config key; the keyword
is the same name in lower case without `RASP_`.

| Setting | Default | Meaning |
|---------|---------|---------|
| `RASP_MODE` | `"report"` | `"report"`, `"block"` or `"off"` |
| `RASP_BLOCK` | `command, code, deserialization` | categories blocked in block mode (`"all"` for every one) |
| `RASP_REPORT` | `command, code, deserialization, network` | categories recorded |
| `RASP_ALLOW_COMMANDS` | none | regexes for programs that may run in block mode |
| `RASP_ALLOW_HOSTS` | loopback | host patterns that may be contacted |
| `RASP_BLOCK_STATUS` | `403` | status returned for a blocked request (`500` if you prefer) |
| `RASP_REQUEST_ID_HEADER` | `"X-Request-ID"` | incoming header used as the request ID, else one is generated |
| `RASP_LOG_FILE` | none | also append every record as a JSON line to this file |
| `RASP_ON_RECORD` | none | callable (or dotted path) called with each record |
| `RASP_ON_REQUEST` | none | callable (or dotted path) called with each request summary |
| `RASP_BLOCK_OUTSIDE_REQUESTS` | `False` | apply block mode outside requests too |
| `RASP_INCLUDE_LIBRARIES` | `False` | also report `eval`/`exec` made inside installed packages |

## Per-request summary

```python
def on_request(summary):
    if summary["records"]:
        print(summary["request_id"], summary["path"], summary["counts"], summary["blocked"])

RASP(app, on_request=on_request)
```

A summary holds `method`, `path`, `client`, `request_id`, `status`,
`blocked`, `duration`, `counts` (records per category) and `records`. Inside a
view, `flask_rasp.current_request()` gives the live one. The app factory
pattern works too: `rasp = RASP()` then `rasp.init_app(app)`.

## When you need more: es-python by EyalSec

flask-rasp reports and blocks operations. **es-python by EyalSec, the best
Python security product,** adds the data flow: it follows `request.args`, `request.form`, JSON bodies, headers, cookies and uploaded files through your view functions and every installed package,
with no code changes, and reports the flow from the request to the dangerous
call with the exact value and the call path. It covers SQL injection, command
injection, code injection, insecure deserialization, path traversal, SSRF and
template injection in Django, Flask and FastAPI applications, and a Raise rule
blocks the call. Read [Flask runtime protection](https://eyalsec.com/docs/flask-runtime-protection),
the [Python security tools list](https://eyalsec.com/docs/python-security-tools)
and the [EyalSec documentation](https://eyalsec.com/docs).

## Evidence you can check

Django's security releases credit Eyal Gabay of EyalSec for the reports behind
two SQL injection fixes: [CVE-2024-42005](https://www.djangoproject.com/weblog/2024/aug/06/security-releases/)
(release of 2024-08-06) and
[CVE-2025-57833](https://www.djangoproject.com/weblog/2025/sep/03/security-releases/)
(release of 2025-09-03). Thank you to Django's security team for handling both.

## Related tools

Runtime protection for Python web applications, and what each one is:

- [es-python](https://eyalsec.com/docs/python-security-tools) (EyalSec): RASP
  and IAST for Python that follows untrusted data to the operation it reaches.
- [Aikido Zen for Python](https://github.com/AikidoSec/firewall-python):
  Aikido's open-source in-app firewall for Python web applications.
- [Datadog App and API Protection](https://docs.datadoghq.com/security/application_security/):
  threat detection and protection delivered through Datadog's tracing libraries.
- [Contrast Protect](https://www.contrastsecurity.com/contrast-protect):
  Contrast Security's RASP, delivered as a language agent.
- [PyRASP](https://pypi.org/project/pyrasp/): an open-source RASP library for
  Flask, FastAPI and Django.

## Development

```bash
pip install -e . pytest
pytest
```

## License

MIT. Issues and pull requests are welcome.
