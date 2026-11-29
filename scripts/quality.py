"""Keep time-bounded observations from the two-target exit check."""

import json
import re
from hashlib import sha256


EVIDENCE_TTL = 24 * 3600
MAINLAND = "CN"
CONFIRM_AFTER = 5 * 60
RETRY_AFTER = 90 * 60
MAX_OBSERVATIONS = 6
PASS = "passed"
FAILURES = {
    "trace-failed", "second-target-failed", "same-ip", "invalid-config", "non-public",
    "wrong-country", "client-delay-failed",
}


def safe_check(check):
    result = {field: check[field] for field in ("at", "status", "country", "origin") if field in check}
    if check["status"] == PASS:
        network = check["network"]
        if not re.fullmatch(r"[0-9a-f]{16}", network):
            network = sha256(network.encode("utf-8")).hexdigest()[:16]
        result.update({"network": network, "latency_ms": check["latency_ms"]})
        delay = check.get("client_delay_ms")
        if type(delay) is int and 0 < delay <= 5000:
            result["client_delay_ms"] = delay
    return result


def load_state(path, now, country_codes):
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        print("出口复核缓存读取失败")
        return {}

    if not isinstance(raw, dict):
        return {}
    state = {}
    for key, record in raw.items():
        if not re.fullmatch(r"[0-9a-f]{24}", key) or not isinstance(record, dict):
            continue
        checks = record.get("checks")
        if not isinstance(checks, list):
            continue
        checks = [
            check for check in checks
            if isinstance(check, dict)
            and check.get("origin") == MAINLAND
            and type(check.get("at")) is int
            and 0 <= now - check["at"] < EVIDENCE_TTL
            and isinstance(check.get("status"), str)
            and check["status"] in {PASS, *FAILURES}
            and (check.get("country") is None or (
                isinstance(check["country"], str) and check["country"] in country_codes
            ))
            and (check["status"] != PASS or (
                check.get("country") and isinstance(check.get("network"), str)
                and type(check.get("latency_ms")) is int and check["latency_ms"] >= 0
            ))
        ]
        if checks:
            state[key] = {
                "source": str(record.get("source", "")),
                "hint": record.get("hint") if isinstance(record.get("hint"), str)
                and record["hint"] in country_codes else None,
                "checks": [safe_check(check) for check in
                           sorted(checks, key=lambda check: check["at"])[-MAX_OBSERVATIONS:]],
            }
    return state


def record_check(state, key, source, check, hint=None):
    if check.get("origin") != MAINLAND:
        raise ValueError("Only mainland observations can be stored")
    checks = state.get(key, {}).get("checks", [])
    recent = [old for old in checks if 0 < check["at"] - old["at"] < EVIDENCE_TTL]
    state[key] = {"source": source, "hint": hint, "checks": (recent + [safe_check(check)])[-MAX_OBSERVATIONS:]}


def recent_passes(record, now):
    checks = [check for check in record.get("checks", [])
              if check.get("origin") == MAINLAND and 0 <= now - check["at"] < EVIDENCE_TTL]
    if checks and checks[-1]["status"] in ("non-public", "invalid-config", "wrong-country", "client-delay-failed"):
        return []
    if len(checks) >= 2 and all(check["status"] != PASS for check in checks[-2:]):
        return []
    passes = []
    country = next((check["country"] for check in reversed(checks) if check.get("country")), None)
    for check in reversed(checks):
        if check.get("country") not in (None, country):
            break
        if check["status"] == PASS:
            passes.append(check)
    return passes


def qualified_exit(record, now, preview=False):
    passes = recent_passes(record, now)
    if not passes:
        return None
    latest = passes[0]
    if preview or ("client_delay_ms" in latest and latest["at"] - passes[-1]["at"] >= CONFIRM_AFTER):
        return latest
    return None
