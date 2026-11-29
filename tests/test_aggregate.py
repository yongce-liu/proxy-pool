import base64
import json
import tempfile
import time
import unittest
from ipaddress import ip_address
from pathlib import Path
from unittest.mock import patch

from aggregate import (
    COUNTRY_CODES,
    PROXYSCRAPE,
    UPSTREAM_EXIT,
    UPSTREAM_LABEL,
    Candidate,
    choose_probes,
    detect_cc,
    proxy_scrape_nodes,
    regional_nodes,
    retain_verified_candidates,
    upstream_exit_cc,
    vpn_gate_candidates,
)
from quality import CONFIRM_AFTER, EVIDENCE_TTL, MAINLAND, PASS, RETRY_AFTER, load_state, qualified_exit, record_check
from verify_exits import check_proxy, mainland_address, verify_mainland_origin


NOW = 2 * EVIDENCE_TTL


def check(age=0, country="US", network="8.8.8.0/24", status=PASS, latency=100, origin=MAINLAND):
    return {"at": NOW - age, "country": country, "network": network, "status": status,
            "latency_ms": latency, "origin": origin, "client_delay_ms": latency}


def record(*checks):
    return {"source": "fixture", "checks": list(checks)}


def confirmed(country="US", network="8.8.8.0/24", latency=100):
    return record(
        check(CONFIRM_AFTER, country=country, network=network, latency=latency),
        check(country=country, network=network, latency=latency),
    )


def candidate(host, country, evidence=UPSTREAM_LABEL, port=80):
    return Candidate({"type": "http", "server": f"{host}.example.com", "port": port},
                     "fixture", country, evidence)


class CountryPoolTest(unittest.TestCase):
    def test_upstream_country_arrows_prefer_exit(self):
        label = "#42 🇨🇦 CA → 🇺🇸 US | Example ASN"
        self.assertEqual(upstream_exit_cc(label), "US")
        self.assertEqual(detect_cc(label), "US")
        self.assertIsNone(detect_cc("🇺🇳 UN | unlabeled"))
        self.assertIsNone(detect_cc("🇹🇼 🇨🇳 | ambiguous"))

    def test_single_pass_and_two_same_window_passes_are_preview_only(self):
        proxy = candidate("new", "TR", UPSTREAM_EXIT)
        candidates = {proxy.key: proxy}
        self.assertEqual(regional_nodes(candidates, {}, NOW), {})
        for checks in ((check(),), (check(59), check())):
            state = {proxy.key: record(*checks)}
            self.assertEqual(regional_nodes(candidates, state, NOW), {})
            self.assertEqual(regional_nodes(candidates, state, NOW, preview=True), {"US": [proxy]})

    def test_confirmed_exit_overrides_label_and_keeps_singletons(self):
        proxy = candidate("single", "TR")
        candidates = {proxy.key: proxy}
        state = {proxy.key: confirmed(country="FI")}
        self.assertEqual(regional_nodes(candidates, state, NOW), {"FI": [proxy]})

    def test_recent_failures_and_country_drift_revoke_previous_evidence(self):
        checks = (check(CONFIRM_AFTER + 30), check(30))
        self.assertIsNotNone(qualified_exit(record(*checks, check(status="trace-failed", country=None)), NOW))
        self.assertIsNone(qualified_exit(record(
            *checks, check(10, status="trace-failed", country=None), check(status="trace-failed", country=None),
        ), NOW))
        self.assertIsNone(qualified_exit(record(*checks, check(country="TR")), NOW))
        self.assertIsNone(qualified_exit(record(
            *checks, check(country="TR", status="second-target-failed"),
        ), NOW))

    def test_gate_keeps_distinct_hosts_and_prefers_distinct_exit_networks(self):
        first = candidate("first", "US")
        same_host = candidate("first", "US", port=443)
        same_network = candidate("second", "US")
        other_network = candidate("third", "US")
        candidates = {node.key: node for node in (first, same_host, same_network, other_network)}
        state = {
            first.key: confirmed(latency=10),
            same_host.key: confirmed(network="1.0.0.0/24", latency=40),
            same_network.key: confirmed(latency=20),
            other_network.key: confirmed(network="9.9.9.0/24", latency=30),
        }
        self.assertEqual(regional_nodes(candidates, state, NOW)["US"], [first, other_network, same_network])

    def test_probe_budget_reserves_a_slot_for_uncovered_countries(self):
        old = [candidate(f"old{number}", "US") for number in range(3)]
        gap = candidate("new", "TR")
        candidates = {node.key: node for node in (*old, gap)}
        state = {node.key: record(check(RETRY_AFTER + CONFIRM_AFTER), check(RETRY_AFTER)) for node in old}
        self.assertEqual(choose_probes(candidates, state, NOW, ("TR",), 3), [old[0], old[1], gap])

    def test_probe_waits_for_independent_window_and_can_reuse_profile(self):
        proxy = candidate("cached", "US")
        candidates = {proxy.key: proxy}
        self.assertEqual(choose_probes(candidates, {proxy.key: record(check(60))}, NOW, (), 10), [])
        ready = {proxy.key: record(check(CONFIRM_AFTER))}
        self.assertEqual(choose_probes(candidates, ready, NOW, (), 10), [proxy])
        with tempfile.TemporaryDirectory() as directory:
            profile = Path(directory, "clash.yaml")
            profile.write_text(json.dumps({"proxies": [proxy.proxy]}), encoding="utf-8")
            reloaded = {}
            retain_verified_candidates(reloaded, ready, NOW, profile)
        self.assertEqual(regional_nodes(reloaded, ready, NOW, preview=True)["US"][0].key, proxy.key)

    def test_prioritized_regions_receive_multiple_attempts(self):
        focus = [candidate(f"{cc}{index}", cc) for index in range(4) for cc in ("TR", "ID")]
        extras = [candidate(cc, cc) for cc in ("US", "JP", "KR", "DE", "IN", "AE", "UY")]
        candidates = {node.key: node for node in (*extras, *focus)}
        chosen = choose_probes(candidates, {}, NOW, ("TR", "ID"), 8)
        self.assertEqual([node.country for node in chosen], ["TR"] * 4 + ["ID"] * 4)
        self.assertEqual(len(chosen), 8)

    def test_proxy_scrape_keeps_public_tls_capable_country_candidates(self):
        base = {"alive": True, "ssl": True, "ip_data": {"countryCode": "TR"},
                "protocol": "socks5", "ip": "8.8.8.8", "port": 443, "uptime": 95}
        sources = [
            base,
            dict(base, ip="10.10.10.10"),
            dict(base, protocol="socks4"),
            dict(base, ssl=False),
            dict(base, alive=False),
            dict(base, ip_data={"countryCode": "ID"}),
        ]
        self.assertEqual(proxy_scrape_nodes(json.dumps({"proxies": sources}), "TR"), [
            {"server": "8.8.8.8", "port": 443, "type": "socks5"},
        ])

    def test_proxy_scrape_gets_a_slot_and_disappeared_listings_are_not_retained(self):
        primary = [candidate(f"top{i}", "TR", UPSTREAM_EXIT) for i in range(4)]
        supplemental = Candidate({"type": "socks5", "server": "8.8.4.4", "port": 443},
                                 PROXYSCRAPE, "TR", UPSTREAM_LABEL)
        http = Candidate({"type": "http", "server": "8.8.8.8", "port": 443},
                         PROXYSCRAPE, "TR", UPSTREAM_LABEL)
        all_nodes = {node.key: node for node in (*primary, supplemental, http)}
        self.assertEqual(choose_probes(all_nodes, {}, NOW, ("TR",), 4)[:2], [supplemental, http])
        state = {supplemental.key: dict(confirmed(country="TR"), source=PROXYSCRAPE)}
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory, "clash.yaml")
            file.write_text(json.dumps({"proxies": [supplemental.proxy]}), encoding="utf-8")
            candidates = {}
            retain_verified_candidates(candidates, state, NOW, file)
        self.assertEqual(candidates, {})

    def test_old_cache_schema_and_expired_observations_never_count(self):
        current, legacy, expired = "a" * 24, "b" * 24, "c" * 24
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "state.json")
            path.write_text(json.dumps({
                current: confirmed(),
                legacy: {"status": "verified", "country": "US", "checked_at": NOW},
                expired: record(check(EVIDENCE_TTL)),
            }), encoding="utf-8")
            state = load_state(path, NOW, COUNTRY_CODES)
        self.assertEqual(set(state), {current})
        record_check(state, current, "fixture", check())
        self.assertEqual(len(state[current]["checks"]), 2)

    def test_foreign_or_unstamped_evidence_cannot_confirm_exit(self):
        self.assertIsNone(qualified_exit(record(check(CONFIRM_AFTER, origin="US"), check()), NOW))
        self.assertIsNone(qualified_exit(record(check(CONFIRM_AFTER, origin="JP"), check(origin="JP")), NOW,
                                         preview=True))
        with self.assertRaises(ValueError):
            record_check({}, "d" * 24, "fixture", check(origin="US"))

    def test_last_mainland_check_must_pass_the_client_delay(self):
        latest = check()
        del latest["client_delay_ms"]
        self.assertIsNone(qualified_exit(record(check(CONFIRM_AFTER), latest), NOW))
        self.assertIsNone(qualified_exit(record(
            check(CONFIRM_AFTER + 5), check(5), check(status="client-delay-failed"),
        ), NOW))

    def test_origin_reports_agree_on_mainland_and_the_same_ipv4_address(self):
        address = ip_address("8.8.8.8")
        ipip = f"当前 IP：{address}  来自于：中国 上海 上海"
        self.assertEqual(mainland_address(ipip), address)
        self.assertIsNone(mainland_address(ipip.replace("上海 上海", "香港")))
        self.assertIsNone(mainland_address(ipip.replace("中国", "日本")))
        with patch("verify_exits.public_addresses", return_value=[str(address)]):
            for location, trace_address in (("JP", address), ("CN", ip_address("1.1.1.1")), (MAINLAND, address)):
                trace = f"ip={trace_address}\nloc={location}"
                with patch("verify_exits.origin_request", side_effect=[ipip, trace]):
                    origin, _ = verify_mainland_origin(None, None, time.monotonic() + 8)
                self.assertEqual(origin, address if (location, trace_address) == (MAINLAND, address) else None)

    def test_openvpn_conversion_uses_inline_material_only(self):
        profile = "client\nremote 1.1.1.1 443\nproto tcp-client\nca /tmp/external.pem\n"
        inline = profile + "<ca>\ncertificate\n</ca>\n"
        row = [""] * 15
        row[6] = "UY"
        row[14] = base64.b64encode(inline.encode()).decode()
        self.assertEqual(vpn_gate_candidates(",".join(row))["UY"], [{
            "type": "openvpn", "server": "1.1.1.1", "port": 443, "proto": "tcp", "ca": "certificate\n",
        }])
        row[14] = base64.b64encode(profile.encode()).decode()
        self.assertEqual(dict(vpn_gate_candidates(",".join(row))), {})

    def test_live_probe_requires_the_second_target_and_preserves_observed_country(self):
        with patch("verify_exits.trace", return_value=(ip_address("1.1.1.1"), "TR")), \
             patch("verify_exits.responds", return_value=False):
            result = check_proxy(10000, ip_address("8.8.8.8"), (("https://example.org", "204"),),
                                 time.monotonic() + 10)
        self.assertEqual((result.status, result.country), ("second-target-failed", "TR"))

    def test_secondary_destination_falls_back_without_faking_success(self):
        urls = (("https://example.org", "204"), ("https://example.com", "200"))
        with patch("verify_exits.trace", return_value=(ip_address("1.1.1.1"), "ID")), \
             patch("verify_exits.responds", side_effect=[False, True]) as request:
            result = check_proxy(10000, ip_address("8.8.8.8"), urls, time.monotonic() + 10)
        self.assertEqual(request.call_count, 2)
        self.assertEqual((result.status, result.country, result.target), (PASS, "ID", urls[1][0]))


if __name__ == "__main__":
    unittest.main()
