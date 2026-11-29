"""Check two HTTPS targets per exit through an isolated Mihomo process."""

import ipaddress
import re
import shutil
import socket
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path

import yaml

from quality import PASS


PROBE_LIMIT = 60
PROBE_SECONDS = 60
PROBE_WORKERS = 10
TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"
SECOND_TARGETS = (
    ("https://www.gstatic.com/generate_204", "204"),
    ("https://en.wikipedia.org/robots.txt", "200"),
)
PROXY_ERROR = re.compile(r"\bproxy (\d+):")


@dataclass(frozen=True)
class Observation:
    status: str
    country: str | None = None
    network: str | None = None
    latency_ms: int | None = None
    target: str | None = None


def curl(proxy, url, seconds, output_options=()):
    try:
        return subprocess.run(
            [
                "curl", "--disable", "--silent", "--fail", "--noproxy", "",
                "--proto", "=https", "--proxy", proxy, "--max-time", str(seconds),
                "--max-filesize", "65536", *output_options, url,
            ],
            capture_output=True, text=True, timeout=seconds + 0.2,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None


def public_ip(address):
    return address.is_global and not address.is_multicast


def trace(proxy, seconds):
    response = curl(proxy, TRACE_URL, seconds)
    if response is None or response.returncode:
        return None
    values = dict(line.split("=", 1) for line in response.stdout.splitlines() if "=" in line)
    try:
        exit_ip = ipaddress.ip_address(values.get("ip", ""))
    except ValueError:
        return None
    country = values.get("loc", "")
    if public_ip(exit_ip) and re.fullmatch(r"[A-Z]{2}", country):
        return exit_ip, country
    return None


def responds(proxy, target, seconds):
    url, expected_status = target
    response = curl(proxy, url, seconds, ("--output", "/dev/null", "--write-out", "%{http_code}"))
    return response is not None and response.returncode == 0 and response.stdout == expected_status


def public_addresses(host, deadline):
    try:
        return [host] if public_ip(ipaddress.ip_address(host)) else []
    except ValueError:
        pass
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return None
    try:
        resolved = subprocess.run(
            ["getent", "--", "ahosts", host], capture_output=True, text=True,
            timeout=min(remaining, 3),
        )
        addresses = {ipaddress.ip_address(row.split()[0]) for row in resolved.stdout.splitlines() if row.strip()}
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return []
    return sorted(str(address) for address in addresses) if addresses and all(map(public_ip, addresses)) else []


def write_config(directory, proxies, hosts=None):
    with ExitStack() as stack:
        listeners = []
        for proxy in proxies:
            sock = stack.enter_context(socket.socket())
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
            listeners.append({
                "name": f"probe-{port}", "type": "mixed", "listen": "127.0.0.1",
                "port": port, "proxy": proxy["name"],
            })
        config = {
            "allow-lan": False,
            "mode": "rule",
            "log-level": "warning",
            "tun": {"enable": False},
            "ipv6": True,
            "hosts": hosts or {},
            "proxies": proxies,
            "listeners": listeners,
            "rules": ["MATCH,REJECT"],
        }
        path = directory / "config.yaml"
        path.write_text(yaml.safe_dump(config), encoding="utf-8")
        return path, [listener["port"] for listener in listeners]


def wait_for_port(process, port, deadline):
    while process.poll() is None and time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), 0.1):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def check_proxy(port, baseline_ip, targets, deadline):
    remaining = deadline - time.monotonic()
    if remaining < 2:
        return None
    start = time.monotonic()
    proxy = f"http://127.0.0.1:{port}"
    result = trace(proxy, min(6, remaining - 1))
    if deadline - time.monotonic() < 0.5:
        return None
    if result is None:
        return Observation("trace-failed") if remaining >= 7 else None
    ip, country = result
    if ip == baseline_ip:
        return Observation("same-ip")
    for index, target in enumerate(targets):
        remaining = deadline - time.monotonic()
        if remaining < 1:
            return None
        budget = 4 if index == len(targets) - 1 else 2.5
        seconds = min(budget, remaining)
        if responds(proxy, target, seconds):
            break
        if seconds < budget:
            return None
    else:
        return Observation("second-target-failed", country)
    prefix_length = 24 if ip.version == 4 else 48
    exit_network = ipaddress.ip_network((ip, prefix_length), strict=False)
    return Observation(PASS, country, str(exit_network), round((time.monotonic() - start) * 1000), target[0])


def run_probes(binary, directory, proxies, hosts, baseline, targets, deadline, results):
    log_path = directory / "mihomo.log"
    while proxies and time.monotonic() < deadline - 1:
        config, ports = write_config(directory, proxies, hosts)
        with log_path.open("wb") as log, subprocess.Popen(
            [binary, "-d", str(directory), "-f", str(config)],
            stdin=subprocess.DEVNULL, stdout=log, stderr=log,
        ) as process:
            try:
                if wait_for_port(process, ports[0], min(deadline, time.monotonic() + 3)):
                    with ThreadPoolExecutor(max_workers=PROBE_WORKERS) as pool:
                        checks = pool.map(
                            lambda port: check_proxy(port, baseline[0], targets, deadline - 0.3), ports,
                        )
                        for proxy, result in zip(proxies, checks):
                            if result is not None:
                                results[proxy["name"]] = result
                    return None
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=0.3)
                    except subprocess.TimeoutExpired:
                        process.kill()
        # A bad upstream node should not prevent the rest of the batch from being checked.
        match = PROXY_ERROR.search(log_path.read_text(encoding="utf-8", errors="replace"))
        if match is None or int(match[1]) >= len(proxies):
            return "独立 Mihomo 实例未启动"
        rejected = proxies.pop(int(match[1]))
        results[rejected["name"]] = Observation("invalid-config")
    return None


def probe_exits(binary, proxies):
    """Return observations, a batch error if any, and the network context."""
    if not proxies:
        return {}, None, {}
    if shutil.which("curl") is None or shutil.which("getent") is None:
        return {}, "需要 curl 和 getent 执行出口验证", {}

    deadline = time.monotonic() + PROBE_SECONDS
    baseline = trace("", 5)
    if baseline is None:
        return {}, "无法获取当前网络的基准出口", {}
    targets = tuple(option for option in SECOND_TARGETS if responds("", option, 3))
    if not targets:
        return {}, "第二 HTTPS 测试目标均未通过基准检查", {"baseline_country": baseline[1]}
    context = {"baseline_country": baseline[1], "second_targets": [target[0] for target in targets]}

    hosts = {}
    results = {}
    hostname_list = list(dict.fromkeys(proxy["server"] for proxy in proxies))
    lookup_deadline = min(deadline, time.monotonic() + 8)
    with ThreadPoolExecutor(max_workers=PROBE_WORKERS) as pool:
        addresses = dict(zip(hostname_list, pool.map(
            lambda host: public_addresses(host, lookup_deadline), hostname_list,
        )))
    ready = []
    for proxy in proxies:
        host = proxy["server"]
        resolved = addresses[host]
        if resolved:
            if resolved != [host]:
                hosts[host] = resolved
            ready.append(proxy)
        elif resolved == []:
            results[proxy["name"]] = Observation("non-public")
    with tempfile.TemporaryDirectory(prefix="proxy-pool-exits-") as temp_dir:
        reason = run_probes(binary, Path(temp_dir), ready, hosts, baseline, targets, deadline, results)
    return results, reason, context
