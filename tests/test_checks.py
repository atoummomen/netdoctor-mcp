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
