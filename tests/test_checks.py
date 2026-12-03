import subprocess

from netdoctor import checks


PING = """4 packets transmitted, 4 received, 0% packet loss, time 603ms
rtt min/avg/max/mdev = 1.1/2.2/3.3/0.4 ms"""
LOSS = "4 packets transmitted, 0 received, 100% packet loss, time 3000ms"


def test_parse_ping():
    result = checks.parse_ping(PING)
    assert result["loss_pct"] == 0
    assert result["rtt_avg_ms"] == 2.2
    assert result["sent"] == 4
    assert checks.parse_ping(LOSS)["loss_pct"] == 100
    assert checks.parse_ping(LOSS)["rtt_avg_ms"] is None


def test_ping_distinguishes_permission_error_from_loss(monkeypatch):
    answers = iter([
        subprocess.CompletedProcess([], 2, "", "ping: Operation not permitted"),
        subprocess.CompletedProcess([], 1, LOSS, ""),
    ])
    monkeypatch.setattr(checks, "_command", lambda *args, **kwargs: next(answers))
    failure = checks._ping_one("public", "1.1.1.1", 4)
    no_replies = checks._ping_one("public", "1.1.1.1", 4)
    assert "Operation not permitted" in failure["error"]
    assert "loss_pct" not in failure
    assert no_replies["loss_pct"] == 100
    assert no_replies["received"] == 0
    assert "error" not in no_replies


def test_ping_missing_binary(monkeypatch):
    def missing(*args, **kwargs):
        raise FileNotFoundError

    monkeypatch.setattr(checks, "_command", missing)
    result = checks._ping_one("public", "1.1.1.1", 1)
    assert "FileNotFoundError" in result["error"]
    assert "loss_pct" not in result
