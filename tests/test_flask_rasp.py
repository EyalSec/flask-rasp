import base64
import json
import pickle
import subprocess

import pytest

from flask_rasp import _guard
from testapp import create_app


@pytest.fixture
def summaries():
    got = []
    yield got
    _guard.uninstall()


def b64pickle(obj):
    return base64.b64encode(pickle.dumps(obj))


def test_report_mode_tags_command_with_request(summaries):
    c = create_app(on_request=summaries.append).test_client()
    r = c.get("/ping?host=8.8.8.8;id", headers={"X-Request-ID": "req-7"},
              environ_base={"REMOTE_ADDR": "10.9.8.7"})
    assert r.status_code == 200 and r.data == b"rc=0"
    s = summaries[-1]
    assert (s["method"], s["path"], s["client"], s["request_id"]) == ("GET", "/ping", "10.9.8.7", "req-7")
    assert s["status"] == 200 and s["blocked"] is False
    rec = [x for x in s["records"] if x["category"] == "command"][0]
    assert rec["detail"] == "true 8.8.8.8;id"
    assert rec["request"]["request_id"] == "req-7" and "testapp.py" in rec["site"]


def test_report_mode_subprocess_eval_pickle(summaries):
    c = create_app(on_request=summaries.append).test_client()
    assert c.get("/run?arg=zz").status_code == 200
    assert c.get("/calc?expr=6*7").data == b"42"
    assert c.post("/load", data=b64pickle(subprocess.CompletedProcess)).status_code == 200
    assert any(r["category"] == "command" for r in summaries[0]["records"])
    assert summaries[1]["records"][0]["detail"] == "6*7"
    assert any(r["detail"] == "subprocess.CompletedProcess" for r in summaries[2]["records"])


@pytest.mark.parametrize("method,url,data", [
    ("get", "/ping?host=x;id", None),
    ("get", "/run?arg=x", None),
    ("get", "/calc?expr=__import__('os').getcwd()", None),
    ("post", "/load", b64pickle(subprocess.CompletedProcess)),
])
def test_block_mode_returns_403(summaries, method, url, data):
    c = create_app(mode="block", on_request=summaries.append).test_client()
    r = getattr(c, method)(url, data=data)
    assert r.status_code == 403
    assert b"Blocked by runtime protection" in r.data
    s = summaries[-1]
    assert s["blocked"] is True and s["status"] == 403
    assert s["request_id"] in r.get_data(as_text=True)


def test_json_block_response(summaries):
    c = create_app(mode="block").test_client()
    r = c.get("/calc?expr=1", headers={"Accept": "application/json"})
    assert r.status_code == 403 and r.get_json()["detail"] == "Blocked by runtime protection."


def test_config_and_categories(summaries):
    app = create_app({"RASP_MODE": "block", "RASP_BLOCK": "code"}, on_request=summaries.append)
    c = app.test_client()
    assert c.get("/ping?host=x").status_code == 200
    assert c.get("/calc?expr=1").status_code == 403
    assert summaries[0]["records"] and not summaries[0]["blocked"]


def test_block_status_500(summaries):
    c = create_app(mode="block", block_status=500).test_client()
    assert c.get("/calc?expr=1").status_code == 500


def test_allow_commands(summaries):
    c = create_app(mode="block", allow_commands=[r"^true$"]).test_client()
    assert c.get("/ping?host=x").status_code == 200


def test_view_can_handle_guard_blocked(summaries):
    c = create_app(mode="block", on_request=summaries.append).test_client()
    assert c.get("/caught").data == b"handled"
    assert summaries[-1]["blocked"] is True and summaries[-1]["status"] == 200


def test_block_applies_only_inside_requests(summaries):
    c = create_app(mode="block").test_client()
    c.get("/whoami")
    assert subprocess.run(["true"]).returncode == 0


def test_env_configuration(summaries, monkeypatch):
    monkeypatch.setenv("RASP_MODE", "block")
    assert create_app().test_client().get("/calc?expr=1").status_code == 403


def test_off_mode(summaries):
    c = create_app(mode="off", on_request=summaries.append).test_client()
    assert c.get("/calc?expr=2").data == b"2" and summaries == []


def test_current_request_and_generated_id(summaries):
    c = create_app(on_request=summaries.append).test_client()
    rid = c.get("/whoami").get_json()["request_id"]
    assert rid and len(rid) == 32 and summaries[-1]["request_id"] == rid


def test_log_file_and_on_record(tmp_path, summaries):
    log, recs = tmp_path / "rasp.jsonl", []
    c = create_app(log_file=str(log), on_record=recs.append).test_client()
    c.get("/calc?expr=3")
    line = json.loads(log.read_text().splitlines()[0])
    assert line["category"] == "code" and line["request"]["path"] == "/calc"
    assert recs[0]["detail"] == "3"


def test_threaded_requests_are_kept_apart(summaries):
    import threading
    app = create_app(on_request=summaries.append)

    def hit(i):
        app.test_client().get(f"/calc?expr={i}", headers={"X-Request-ID": f"r{i}"})

    ts = [threading.Thread(target=hit, args=(i,)) for i in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert len(summaries) == 8
    for s in summaries:
        assert [r["detail"] for r in s["records"]] == [s["request_id"][1:]]
