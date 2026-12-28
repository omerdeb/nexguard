import json
import threading

import pytest
from fastapi.testclient import TestClient

from nexguard import hatabildirim

DSN = "https://anahtar@example.invalid/1"


def test_off_without_dsn(monkeypatch):
    monkeypatch.delenv(hatabildirim.ENV, raising=False)
    assert hatabildirim.start() is False
    monkeypatch.setenv(hatabildirim.ENV, "   ")
    assert hatabildirim.start() is False


def test_event_without_exception_is_dropped():
    assert hatabildirim.minimal_event({"message": "10.20.30.40 engellendi"}) is None


def test_missing_sdk_only_warns(monkeypatch, capsys):
    import sys
    monkeypatch.setitem(sys.modules, "sentry_sdk", None)
    assert hatabildirim.start(DSN) is False
    assert "kurulu değil" in capsys.readouterr().err


@pytest.fixture()
def sent():
    """Gerçek SDK'yı ağa çıkmayan bir taşıyıcıyla açar; Sentry'ye gidecek zarfları toplar."""
    sentry_sdk = pytest.importorskip("sentry_sdk")
    from sentry_sdk.transport import Transport

    out = []

    class Capture(Transport):
        def capture_envelope(self, envelope):
            out.append(envelope.serialize().decode())

    assert hatabildirim.start(DSN, transport=Capture) is True
    yield out
    sentry_sdk.get_client().close()
    sentry_sdk.init()


def test_bad_dsn_only_warns(capsys):
    pytest.importorskip("sentry_sdk")
    assert hatabildirim.start("bu-bir-dsn-degil") is False
    assert "geçerli bir DSN değil" in capsys.readouterr().err


def test_request_error_is_reported_without_private_data(env, sent):
    client, _ = env
    app = client.app

    @app.post("/patla")
    async def patla():
        gizli_degisken = "degisken-sirri"
        raise RuntimeError(f"10.20.30.40 icin hata {len(gizli_degisken)}")

    c = TestClient(app, raise_server_exceptions=False, cookies={"oturum": "cerez-sirri"})
    r = c.post("/patla?token=sorgu-sirri", data={"password": "parola-sirri"},
               headers={"X-Forwarded-For": "10.50.60.70", "User-Agent": "ajan-sirri"})
    assert r.status_code == 500

    assert len(sent) == 1
    for private in ("10.20.30.40", "10.50.60.70", "degisken-sirri", "cerez-sirri", "sorgu-sirri",
                    "parola-sirri", "ajan-sirri", "/patla", "/home/", str(hatabildirim.PACKAGE_DIR)):
        assert private not in sent[0], private
    event = json.loads(sent[0].splitlines()[-1])
    exc = event["exception"]["values"][-1]
    assert exc["type"] == "RuntimeError"
    assert exc["stacktrace"]["frames"][-1]["function"] == "patla"
    assert any(f["filename"] == "nexguard/app.py" and f["in_app"] for f in exc["stacktrace"]["frames"])


def test_background_thread_error_is_reported(sent):
    def job():
        raise ValueError("10.50.60.70")

    t = threading.Thread(target=job)
    t.start()
    t.join()
    assert len(sent) == 1
    assert "ValueError" in sent[0] and "10.50.60.70" not in sent[0]


def test_expected_http_errors_are_not_reported(env, sent):
    client, _ = env
    assert client.get("/yok").status_code == 404
    assert client.get("/").status_code == 303
    assert sent == []
