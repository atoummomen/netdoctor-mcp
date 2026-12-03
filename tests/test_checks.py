import asyncio
import json
import socket
import subprocess

import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.rrset
import pytest

from netdoctor import checks


PING = """4 packets transmitted, 4 received, 0% packet loss, time 603ms
rtt min/avg/max/mdev = 1.1/2.2/3.3/0.4 ms"""
LOSS = "4 packets transmitted, 0 received, 100% packet loss, time 3000ms"
PROC = """Inter-| sta-|   Quality        |   Discarded packets               | Missed | WE
 face | tus | link level noise |  nwid  crypt   frag  retry   misc | beacon | 22
wlp4s0: 0000   70.  -36.  -256        0      0      0     11      2        0
"""
IW = """signal: -40 [-42, -43] dBm
tx bitrate: 866.7 MBit/s
rx bitrate: 780.0 MBit/s
tx retries: 12
tx failed: 1
"""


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


@pytest.mark.parametrize(("count", "expected"), [(-1, "1"), (99, "10")])
def test_ping_counts_and_per_destination_routes(monkeypatch, count, expected):
    calls = []

    def command(args, **kwargs):
        if args[0] == "ip":
            assert args[:5] == ["ip", "-j", "-4", "route", "get"]
            assert args[-2:] == ["ipproto", "icmp"]
            if args[5] == "9.9.9.9":
                return subprocess.CompletedProcess(args, 0, '[{"dev":"tun0"}]', "")
            interface = "eth0" if args[5] == "1.1.1.1" else "eth1"
            route = {"dev": interface, "gateway": "192.0.2.1"}
            return subprocess.CompletedProcess(args, 0, json.dumps([route]), "")
        calls.append(args)
        return subprocess.CompletedProcess(args, 0, PING, "")

    monkeypatch.setattr(checks, "_command", command)
    result = asyncio.run(checks.ping_hosts(count))
    assert result["gateway_found"]
    assert len(calls) == 5
    assert all(args[args.index("-c") + 1] == expected for args in calls)
    assert {args[args.index("-I") + 1] for args in calls if "-I" in args} == {"eth0", "eth1"}
    public_routes = {entry["ip"]: entry["route"] for entry in result["results"] if entry["target"] == "public"}
    assert public_routes["1.1.1.1"] == {"interface": "eth0", "gateway": "192.0.2.1"}
    assert public_routes["9.9.9.9"] == {"interface": "tun0", "gateway": None}


def test_same_gateway_on_same_interface_is_pinged_once(monkeypatch):
    monkeypatch.setattr(checks, "_route_to", lambda ip: {"gateway": "192.0.2.1", "interface": "eth0"})
    monkeypatch.setattr(checks, "_ping_one", lambda label, ip, count, dev: {"target": label, "ip": ip})
    result = asyncio.run(checks.ping_hosts())
    assert [entry["ip"] for entry in result["results"] if entry["target"] == "gateway"] == ["192.0.2.1"]


def test_ping_routes_fail_without_suppressing_public_probes(monkeypatch):
    def command(args, **kwargs):
        if args[0] == "ip":
            raise FileNotFoundError("ip")
        return subprocess.CompletedProcess(args, 0, PING, "")

    monkeypatch.setattr(checks, "_command", command)
    result = asyncio.run(checks.ping_hosts())
    assert not result["gateway_found"]
    assert len(result["results"]) == 3
    assert all("FileNotFoundError" in entry["route"]["error"] for entry in result["results"])
    assert all(entry["loss_pct"] == 0 for entry in result["results"])


@pytest.mark.parametrize("stdout", [
    "[]", "not json", '[{"dev": ""}]', '[{"dev": "eth0", "gateway": "not-an-ip"}]',
])
def test_route_lookup_rejects_malformed_output(monkeypatch, stdout):
    monkeypatch.setattr(checks, "_command", lambda *args, **kwargs: subprocess.CompletedProcess(args, 0, stdout, ""))
    assert checks._route_to("1.1.1.1") == {"error": "unexpected route lookup output"}


def test_route_lookup_reports_command_failure(monkeypatch):
    monkeypatch.setattr(
        checks, "_command",
        lambda *args, **kwargs: subprocess.CompletedProcess(args, 2, "", "RTNETLINK answers: Network is unreachable"),
    )
    assert checks._route_to("1.1.1.1") == {"error": "RTNETLINK answers: Network is unreachable"}


def test_dns_follows_cname_and_uses_only_matching_a_records(monkeypatch):
    def reply(query, endpoint, *, port, timeout, ignore_unexpected, raise_on_truncation):
        assert endpoint == "1.1.1.1"
        assert port == 53
        assert timeout == 3
        assert not ignore_unexpected
        assert raise_on_truncation
        response = dns.message.make_response(query)
        response.answer.extend([
            dns.rrset.from_text("Example.COM.", 30, "IN", "CNAME", "alias.example.com."),
            dns.rrset.from_text("alias.example.com.", 30, "IN", "CNAME", "target.example.com."),
            dns.rrset.from_text("target.example.com.", 30, "IN", "A", "192.0.2.2", "192.0.2.1"),
            dns.rrset.from_text("other.example.com.", 30, "IN", "A", "192.0.2.3"),
        ])
        return dns.message.from_wire(response.to_wire())

    monkeypatch.setattr(dns.query, "udp", reply)
    result = checks._query_a("1.1.1.1", "example.com.")
    assert result["ips"] == ["192.0.2.1", "192.0.2.2"]
    assert result["rcode"] == dns.rcode.NOERROR
    assert result["ms"] >= 0


@pytest.mark.parametrize(("exc", "message"), [
    (dns.exception.FormError, "invalid DNS reply"),
    (dns.query.UnexpectedSource, "unexpected address or port"),
    (dns.exception.Timeout, "DNS query timed out"),
])
def test_dns_udp_errors_are_not_empty_answers(monkeypatch, exc, message):
    def udp(*args, **kwargs):
        raise exc

    monkeypatch.setattr(dns.query, "udp", udp)
    result = checks._query_a("1.1.1.1", "example.com.")
    assert message in result["error"]
    assert "ips" not in result


def test_dns_reports_truncation_in_a_matching_response(monkeypatch):
    def udp(query, *args, **kwargs):
        response = dns.message.make_response(query)
        response.flags |= dns.flags.TC
        return dns.message.from_wire(response.to_wire(), raise_on_truncation=True)

    monkeypatch.setattr(dns.query, "udp", udp)
    assert checks._query_a("1.1.1.1", "example.com.") == {
        "error": "truncated DNS reply (TCP fallback unavailable)",
    }


@pytest.mark.parametrize("bad", [
    "x;cmd", "-x.com", "1.2.3.4", "0x7f000001", "0x7f.0.0.1",
    "::1", "a b.com", "", "x" * 300, "example.com\n",
])
def test_bad_hostnames(bad):
    assert not checks.valid_hostname(bad)


def test_system_timeout():
    assert "timed out" in asyncio.run(checks._system_lookup("example.com", timeout=0))["error"]


def test_public_names_not_flagged_private():
    assert not any(checks.looks_private(n) for n in ["example.com", "github.com.", "a.b.co.uk"])


def test_dns_rejects_bad_domain():
    with pytest.raises(ValueError, match="Enter a DNS hostname"):
        asyncio.run(checks.dns_compare("bad domain"))


@pytest.mark.parametrize("domain", ["example.com", "example.com.", "printer"])
def test_dns_public_queries_require_opt_in(monkeypatch, domain):
    def system(name):
        assert name == domain
        return {"ips": ["192.0.2.1"]}

    def public(*args):
        pytest.fail("DNS name was forwarded without opt-in")

    monkeypatch.setattr(checks, "_system_resolve", system)
    monkeypatch.setattr(checks, "_query_a", public)
    result = asyncio.run(checks.dns_compare(domain))
    assert not result["public_queried"]
    assert list(result["resolvers"]) == ["system"]
    assert any("Public DNS queries skipped" in note for note in result["notes"])


@pytest.mark.parametrize("name", ["printer", "nas.local", "router.home.", "host.corp", "x.home.arpa", "localhost", "a.lan"])
def test_private_names_never_go_to_public_resolvers(monkeypatch, name):
    called = []
    monkeypatch.setattr(checks, "_query_a", lambda *a, **k: called.append(a) or {})
    monkeypatch.setattr(checks, "_system_resolve", lambda n: {"ips": [], "status": "unresolved"})
    with pytest.raises(ValueError, match="private"):
        asyncio.run(checks.dns_compare(name, query_public=True))
    assert not called
    assert not asyncio.run(checks.dns_compare(name))["public_queried"]  # system-only is still allowed


def test_dns_distinguishes_negative_lookup_from_failures(monkeypatch):
    def system(*args):
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")

    answers = {
        "1.1.1.1": {"ips": [], "rcode": dns.rcode.NXDOMAIN},
        "8.8.8.8": {"ips": [], "rcode": dns.rcode.NOERROR},
        "9.9.9.9": {"error": "DNS query timed out"},
    }
    monkeypatch.setattr(socket, "getaddrinfo", system)
    monkeypatch.setattr(checks, "_query_a", lambda endpoint, _: answers[endpoint])
    result = asyncio.run(checks.dns_compare("example.com.", query_public=True))
    assert result["resolvers"]["system"]["status"] == "unresolved"
    assert result["notes"] == [
        "system name lookup returned no IPv4 addresses",
        "cloudflare returned NXDOMAIN",
        "google returned NOERROR with no A records",
        "quad9 failed: DNS query timed out",
    ]


@pytest.mark.parametrize(("public_sets", "expected"), [
    (
        [["192.0.2.1"], ["192.0.2.2"], ["192.0.2.1", "192.0.2.2"]],
        "IPv4 answers differ: cloudflare, google have partial overlap with the other resolvers.",
    ),
    (
        [["192.0.2.1"], ["192.0.2.1", "192.0.2.3"], ["192.0.2.1", "192.0.2.2"]],
        "IPv4 answers differ: cloudflare, google have partial overlap with the other resolvers.",
    ),
    (
        [["192.0.2.9"]] * 3,
        "IPv4 answers differ: system have no IP in common with the other resolvers.",
    ),
    (
        [["192.0.2.1", "192.0.2.2"]] * 3,
        "identical IPv4 address sets",
    ),
])
def test_dns_compare_checks_all_resolvers(monkeypatch, public_sets, expected):
    answers = dict(zip(checks.PUBLIC_DNS.values(), public_sets))

    def public(endpoint, name):
        assert name == "example.com."
        return {"ips": answers[endpoint], "rcode": dns.rcode.NOERROR}

    monkeypatch.setattr(checks, "_system_resolve", lambda name: {"ips": ["192.0.2.1", "192.0.2.2"]})
    monkeypatch.setattr(checks, "_query_a", public)
    result = asyncio.run(checks.dns_compare("example.com", query_public=True))
    assert result["public_queried"]
    assert any(expected in note for note in result["notes"])


def test_parse_proc_wireless():
    assert checks.parse_proc_wireless(PROC, "wlp4s0") == {
        "link_quality": 70.0, "signal_level_raw": -36.0, "tx_retry_discards": 11,
    }
    empty = PROC.partition("wlp4s0:")[0] + "wlp4s0: 0000 0 0 0 0 0 0 0 0 0\n"
    assert checks.parse_proc_wireless(empty, "wlp4s0") == {}
    assert checks.parse_proc_wireless(empty.replace("0000 0", "bad row"), "wlp4s0") == {}


def test_parse_iw():
    result = checks.parse_iw(IW)
    assert result["tx_retries"] == 12
    assert result["tx_bitrate"] == 866.7
    assert result["signal_dbm"] == -40


def test_parse_iw_link_and_station_counters():
    link = "Connected to e0:1f:ed:56:e4:49 (on wlp4s0)\n\tsignal: -37 dBm\n\trx bitrate: 866.7 MBit/s VHT-MCS 9\n\ttx bitrate: 780.0 MBit/s VHT-MCS 9\n"
    result = checks.parse_iw(link + "\ttx retries:\t304309\n\ttx failed:\t12\n")
    assert result == {"signal_dbm": -37.0, "rx_bitrate": 866.7, "tx_bitrate": 780.0, "tx_retries": 304309, "tx_failed": 12}


def test_split_nmcli_escapes():
    assert checks.split_nmcli(r"yes:my\:ssid\\:270 Mbit/s:55:40") == [
        "yes", "my:ssid\\", "270 Mbit/s", "55", "40",
    ]


def test_wifi_prefers_associated_interface_and_keeps_rates_distinct(monkeypatch):
    def output(args):
        if args == ["iw", "dev", "wlan0", "link"]:
            return "Not connected.\n"
        if args == ["iw", "dev", "wlp4s0", "link"]:
            return "Connected to 02:00:00:00:00:01 (on wlp4s0)\n"
        if args == ["iw", "dev", "wlp4s0", "station", "get", "02:00:00:00:00:01"]:
            return IW
        assert args[0] == "nmcli"
        assert args[-4:] == ["ifname", "wlp4s0", "--rescan", "no"]
        return "no:Other AP:100 Mbit/s:72:36\nyes:Test AP:270 Mbit/s:82:40\n"

    monkeypatch.setattr(checks, "_wifi_interfaces", lambda text: ["wlan0", "wlp4s0"])
    monkeypatch.setattr(checks, "_read_text", lambda path: PROC)
    monkeypatch.setattr(checks, "_optional_output", output)
    result = checks.wifi_status()
    assert result["available"]
    assert result["interface"] == "wlp4s0"
    assert result["ssid"] == "Test AP"
    assert result["ap_max_rate"] == "270 Mbit/s"
    assert result["tx_bitrate"] == 866.7
    assert result["signal_dbm"] == -40
    assert result["signal_pct"] == 82
    assert result["tx_retry_discards"] == 11
    assert result["tx_retries"] == 12
    assert "link_speed" not in result


def test_wifi_malformed_optional_signal_preserves_other_fields(monkeypatch):
    monkeypatch.setattr(checks, "_read_text", lambda path: PROC)
    monkeypatch.setattr(checks, "_wifi_interfaces", lambda text: ["wlp4s0"])
    monkeypatch.setattr(
        checks, "_optional_output",
        lambda args: "yes:Test AP:270 Mbit/s:unknown:40" if args[0] == "nmcli" else "",
    )
    result = checks.wifi_status()
    assert result["ssid"] == "Test AP"
    assert "signal_pct" not in result
    assert "signal_dbm" not in result
    assert result["connection_source"] == "nmcli"
    assert result["tx_retry_discards"] == 11


def test_wifi_carrier_only_without_optional_commands(monkeypatch, tmp_path):
    interface = tmp_path / "wlp4s0"
    interface.mkdir()
    (interface / "carrier").write_text("1\n")
    proc = tmp_path / "wireless"
    proc.write_text(PROC)
    monkeypatch.setattr(checks, "_SYS_NET", tmp_path)
    monkeypatch.setattr(checks, "_PROC_WIRELESS", proc)
    monkeypatch.setattr(checks, "_optional_output", lambda _: "")
    result = checks.wifi_status()
    assert result["available"]
    assert result["connection_source"] == "carrier"
    assert "could not be verified" in result["note"]
    assert result["tx_retry_discards"] == 11


def test_wifi_status_runs_off_event_loop(monkeypatch):
    import threading
    from netdoctor import server
    seen = []
    monkeypatch.setattr(checks, "wifi_status", lambda: seen.append(threading.current_thread()) or {"available": False})
    asyncio.run(server.wifi_status())
    assert seen and seen[0] is not threading.main_thread()
