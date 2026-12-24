from nexguard import db, notify
from tests.conftest import csrf_from, do_login


def test_audit_page_and_run(env, monkeypatch):
    client, _ = env
    from nexguard import checks
    monkeypatch.setattr(checks, "CHECKS", [checks.check_users])
    do_login(client)
    assert "Henüz denetim" in client.get("/m/audit").text
    r = client.post("/m/audit/run", data={"csrf": csrf_from(client, "/m/audit")})
    assert r.status_code == 303
    page = client.get("/m/audit").text
    assert "Son tarama" in page and "Denetim tamamlandı" in page


def test_module_post_requires_login_and_csrf(env):
    client, _ = env
    assert client.post("/m/audit/run", data={"csrf": "x"}).status_code == 303  # girişsiz -> /login
    do_login(client)
    assert client.post("/m/audit/run", data={"csrf": "bad"}).status_code == 400


def test_ddos_page_renders_and_thresholds_validate(env):
    client, _ = env
    do_login(client)
    assert client.get("/m/ddos").status_code == 200
    tok = csrf_from(client, "/m/ddos")
    form = {"csrf": tok}
    for n in ("syn_recv", "conn_per_ip", "rx_pps", "rx_mbps"):
        form[f"{n}_warn"], form[f"{n}_attack"] = "10", "20"
    assert client.post("/m/ddos/thresholds", data=form).status_code == 303
    assert db.get_setting("ddos.syn_recv.attack") == "20"
    form["rx_pps_warn"] = "50"  # uyarı >= saldırı: reddedilmeli
    client.post("/m/ddos/thresholds", data=form)
    assert db.get_setting("ddos.rx_pps.warn") == "10"
    form["rx_pps_warn"] = "abc"
    client.post("/m/ddos/thresholds", data=form)
    assert db.get_setting("ddos.rx_pps.warn") == "10"


def test_ddos_page_ip_links_and_threshold_aria_labels(env, monkeypatch):
    import re
    import time
    from collections import deque
    from nexguard.modules import ddos

    client, _ = env
    do_login(client)

    def sensor_snapshot():
        return {"state": "hazır", "age": 1, "data": {
            "ts": time.time(), "captured": 1000, "scale": 1.0, "syn_pps": 10.0,
            "proto": {k: {"pps": 1.0, "mbps": 0.1} for k in ("tcp", "udp", "icmp", "other")},
            "top": {"udp": [["198.51.100.7", 900.0, 0.5, ""]]}, "spoof": {},
        }}

    monkeypatch.setattr(ddos.sensor, "read", sensor_snapshot)
    monkeypatch.setattr(ddos.monitor, "history", deque([
        ddos.Sample(ts=time.time(), top_ips=[("203.0.113.10", 12)], per_ip=[("203.0.113.10", 12)])
    ]))
    page = client.get("/m/ddos").text
    assert '<button type="button" class="ip-link" data-ip="203.0.113.10">203.0.113.10</button>' in page
    assert '<button type="button" class="ip-link" data-ip="198.51.100.7">198.51.100.7</button>' in page
    assert 'href="/kaynak?ip=198.51.100.7">Araştır</a>' in page
    for name, (_, _, unit) in ddos.DEFAULTS.items():
        label = ddos.LABELS[name]
        assert f'aria-label="{label} uyarı eşiği ({unit})"' in page
        assert f'aria-label="{label} saldırı eşiği ({unit})"' in page
    assert 'style="' not in page and "<script>" not in page and re.search(r"\son[a-z]+\s*=", page) is None

    # Coğrafya özeti yoksa top_ips tablosundaki IP'ler de tıklanabilir olmalı.
    monkeypatch.setattr(ddos.monitor, "history", deque([
        ddos.Sample(ts=time.time(), top_ips=[("192.0.2.5", 9)], per_ip=[])
    ]))
    page = client.get("/m/ddos").text
    assert '<button type="button" class="ip-link" data-ip="192.0.2.5">192.0.2.5</button>' in page


def test_notify_settings_validation_and_secret_not_echoed(env):
    client, _ = env
    do_login(client)
    tok = csrf_from(client, "/settings")
    client.post("/settings/notify", data={"csrf": tok, "webhook_url": "javascript:alert(1)"})
    assert not notify.status()["webhook"]
    secret = "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ_abc"
    client.post("/settings/notify", data={"csrf": tok, "telegram_token": secret, "telegram_chat": "42",
                                          "webhook_url": "https://example.invalid/hook"})
    assert notify.status() == {"telegram": True, "webhook": True, "any": True}
    assert secret not in client.get("/settings").text
    client.post("/settings/notify", data={"csrf": tok, "clear": "1"})
    assert not notify.status()["any"]


def test_notify_send_reports_errors_without_leaking_token(env, monkeypatch):
    client, _ = env
    secret = "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ_abc"
    db.set_setting("notify.telegram_token", secret)
    db.set_setting("notify.telegram_chat", "42")

    def boom(url, payload):
        raise OSError(f"connect failed {url}")
    monkeypatch.setattr(notify, "_post", boom)
    res = notify.send("x")
    assert res == [("telegram", False, "OSError")] and secret not in repr(res)


def test_geoip_page_and_lookup_validation(env):
    client, _ = env
    do_login(client)
    assert client.get("/m/geoip").status_code == 200
    tok = csrf_from(client, "/m/geoip")
    assert client.post("/m/geoip/lookup", data={"csrf": tok, "ip": "not-an-ip"}).status_code == 303
    assert client.post("/m/geoip/lookup", data={"ip": "1.1.1.1"}).status_code in (400, 403)  # CSRF yok


def test_live_map_page_and_api(env):
    from nexguard.modules import ddos
    client, _ = env
    assert client.get("/api/live").status_code == 401  # oturumsuz
    do_login(client)
    assert client.get("/m/harita").status_code == 200
    r = client.get("/api/live")
    assert r.status_code == 200
    body = r.json()
    assert set(body) >= {"level", "countries", "sources", "total", "installed", "state_label", "why", "running", "pressure", "pressure_text"}
    assert r.headers["cache-control"] == "no-store"
    assert ddos.monitor is not None
    home = client.get("/")
    assert home.status_code == 200 and 'id="worldmap"' in home.text and "/static/harita.js" in home.text
