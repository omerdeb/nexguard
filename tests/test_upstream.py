from nexguard import db, mail, notify, upstream


def _stub_threads(monkeypatch):
    started = []

    class FakeThread:
        def __init__(self, group=None, target=None, name=None, args=(), kwargs=None, *, daemon=None):
            self.call = {"target": target, "args": args, "kwargs": kwargs or {}, "name": name, "daemon": daemon}

        def start(self):
            started.append(self.call)

    monkeypatch.setattr(upstream.threading, "Thread", FakeThread)
    return started


def test_saturation_should_alert_and_compose(env):
    assert upstream.saturation(500.0) is None
    db.set_setting("prov.link_mbps", "1000")
    db.set_setting("prov.ip", "198.51.100.10")
    assert upstream.saturation(800.0) == 0.8
    assert "dolu" in upstream.should_alert(850.0, None)
    assert upstream.should_alert(100.0, {"spoof": {"verdict": ""}}) == ""
    reason = upstream.should_alert(100.0, {"spoof": {"verdict": "sahte kaynak"}})
    assert "sahte kaynak" in reason

    subj, body = upstream.compose("hat %90 dolu", 900.0, 120000.0, {"proto": {}})
    assert "198.51.100.10" in body and "900" in body and subj


def test_on_attack_no_transition_when_disabled_or_below_threshold(env, monkeypatch):
    started = _stub_threads(monkeypatch)
    db.set_setting("prov.link_mbps", "1000")

    # Auto-send disabled: never triggers even above saturation or with spoof verdict.
    assert upstream.on_attack(950.0, 200000.0, {"spoof": {"verdict": "sahte kaynak"}}) is False

    db.set_setting("prov.auto", "1")
    # Unknown, negative, or non-numeric link capacity -> saturation() is None -> no transition.
    for cap in ("0", "-100", "invalid"):
        db.set_setting("prov.link_mbps", cap)
        assert upstream.on_attack(950.0, 200000.0, None) is False

    db.set_setting("prov.link_mbps", "1000")
    for rx_mbps, rx_pps, flood in (
        (0.0, 0.0, None),
        (799.0, 0.0, None),
        (100.0, 500000.0, None),
        (100.0, 50000.0, {}),
        (100.0, 50000.0, {"spoof": None}),
        (100.0, 50000.0, {"spoof": {"verdict": ""}}),
    ):
        assert upstream.on_attack(rx_mbps, rx_pps, flood) is False

    assert started == []
    assert db.get_setting("prov.last_ts", "") == ""


def test_on_attack_triggers_on_saturation_or_spoof(env, monkeypatch):
    started = _stub_threads(monkeypatch)
    monkeypatch.setattr(upstream.time, "time", lambda: 5000.0)
    db.set_setting("prov.auto", "1")
    db.set_setting("prov.link_mbps", "1000")

    assert upstream.on_attack(800.0, 120000.0, None) is True
    assert len(started) == 1
    assert started[0]["target"] is upstream.send_now
    assert started[0]["name"] == "prov-alert"
    assert started[0]["daemon"] is True
    assert started[0]["args"] == ("hat %80 dolu (800/1000 Mbit/sn)", 800.0, 120000.0, None)
    assert db.get_setting("prov.last_ts") == "5000.0"

    db.set_setting("prov.last_ts", "0")
    spoof_flood = {"spoof": {"verdict": "Sahte Kaynak"}}
    assert upstream.on_attack(100.0, 50000.0, spoof_flood) is True
    assert len(started) == 2
    assert started[1]["args"] == ("sahte adresli sel (sahte kaynak)", 100.0, 50000.0, spoof_flood)

    # When both saturation and spoof trigger together, saturation reason wins and only one alert fires.
    db.set_setting("prov.last_ts", "0")
    assert upstream.on_attack(850.0, 120000.0, spoof_flood) is True
    assert len(started) == 3
    assert started[2]["args"] == ("hat %85 dolu (850/1000 Mbit/sn)", 850.0, 120000.0, spoof_flood)


def test_on_attack_cooldown_suppresses_duplicates_until_expiry(env, monkeypatch):
    started = _stub_threads(monkeypatch)
    now = [10_000.0]
    monkeypatch.setattr(upstream.time, "time", lambda: now[0])
    db.set_setting("prov.auto", "1")
    db.set_setting("prov.link_mbps", "1000")

    assert upstream.on_attack(900.0, 100000.0, None) is True
    assert upstream.on_attack(900.0, 100000.0, None) is False

    now[0] = 10_000.0 + upstream.COOLDOWN - 1
    assert upstream.on_attack(950.0, 150000.0, {"spoof": {"verdict": "sahte"}}) is False
    assert len(started) == 1
    assert db.get_setting("prov.last_ts") == "10000.0"

    now[0] = 10_000.0 + upstream.COOLDOWN
    assert upstream.on_attack(900.0, 100000.0, None) is True
    assert len(started) == 2
    assert db.get_setting("prov.last_ts") == str(now[0])


def test_compose_and_send_now_edge_cases(env, monkeypatch):
    def fail_socket(*args, **kwargs):
        raise OSError("offline")

    monkeypatch.setattr(upstream.socket, "socket", fail_socket)
    flood = {
        "proto": {"udp": {"mbps": 450.0}, "icmp": {"mbps": 0.4}},
        "spoof": {"verdict": "Sahte kaynak", "distinct": 1200, "ttl_share": 0.9, "ttl_top": 64},
        "top": {
            "udp": [["198.51.100.7", 40000.0, 450.0, "spoof"]],
            "syn": [["203.0.113.5", 10000.0, 20.0]],
        },
    }
    subj, body = upstream.compose("sahte adresli sel", 450.0, 50000.0, flood)
    body_lines = body.splitlines()
    assert "(sunucu IP'si ayarlanmadı)" in subj
    assert "UDP 450 Mbit/sn" in body and "ICMP" not in body
    assert "1200 farklı kaynak" in body and "TTL=64" in body
    assert "  198.51.100.7  UDP  40000 paket/sn  (spoof)" in body_lines
    assert "  203.0.113.5  SYN  10000 paket/sn" in body_lines

    sent_mail = []
    sent_notify = []
    monkeypatch.setattr(mail, "send", lambda *a, **kw: sent_mail.append((a, kw)))
    monkeypatch.setattr(notify, "status", lambda: {"any": True})
    monkeypatch.setattr(notify, "send", lambda msg: sent_notify.append(msg))

    assert "ayarlı değil" in upstream.send_now("test", 900.0, 100000.0, None)
    assert sent_mail == [] and sent_notify == []

    db.set_setting("prov.email", "noc@example.net")
    db.set_setting("smtp.host", "smtp.example.net")
    db.set_setting("smtp.from", "alert@example.net")
    monkeypatch.setattr(upstream.time, "time", lambda: 20_000.0)
    out = upstream.send_now("hat %90 dolu", 900.0, 100000.0, None)
    assert "noc@example.net" in out
    assert len(sent_mail) == 1 and len(sent_notify) == 1
    assert sent_mail[0][0][0] == ["noc@example.net"]
    assert sent_mail[0][1] == {"reply_to": "alert@example.net"}
    assert "noc@example.net" in db.get_setting("prov.last")
    assert db.get_setting("prov.last_ts") == "20000.0"

    monkeypatch.setattr(notify, "status", lambda: {"any": False})
    upstream.send_now("hat %90 dolu", 900.0, 100000.0, None, manual=True)
    assert len(sent_mail) == 2 and len(sent_notify) == 1

    def boom(*a, **kw):
        raise RuntimeError("SMTP down")

    monkeypatch.setattr(mail, "send", boom)
    monkeypatch.setattr(notify, "status", lambda: {"any": True})
    monkeypatch.setattr(upstream.time, "time", lambda: 25_000.0)
    assert upstream.send_now("hat %90 dolu", 900.0, 100000.0, None, manual=True).startswith("Gönderilemedi")
    assert db.get_setting("prov.last_ts") == "20000.0"
    assert upstream.send_now("hat %90 dolu", 900.0, 100000.0, None, manual=False).startswith("Gönderilemedi")
    assert db.get_setting("prov.last_ts") == str(25_000.0 - upstream.COOLDOWN + 300)
    assert len(sent_notify) == 1
