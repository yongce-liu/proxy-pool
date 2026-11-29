"""Check two HTTPS targets per exit through an isolated Mihomo process."""

import ipaddress
import json
import re
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import dataclass, replace
from pathlib import Path

import yaml

from quality import MAINLAND, PASS


PROBE_LIMIT = 60
PROBE_SECONDS = 60
PROBE_WORKERS = 10
ORIGIN_UNAVAILABLE = 78
ORIGIN_URL = "https://myip.ipip.net"
ORIGIN_HOST = "myip.ipip.net"
TRACE_HOST = "www.cloudflare.com"
MAINLAND_DNS = "223.5.5.5"
TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"
CLIENT_DELAY_URL = "https://www.gstatic.com/generate_204"
CLIENT_DELAY_MS = 5000
SECOND_TARGETS = (
    (CLIENT_DELAY_URL, "204"),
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
    client_delay_ms: int | None = None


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
    return parse_trace(response.stdout)


def parse_trace(text):
    values = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)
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


def interface_source(interface):
    routes = subprocess.run(
        ["ip", "-j", "-4", "route", "show", "default", "dev", interface, "table", "main"],
        capture_output=True, text=True, timeout=4, check=True,
    )
    for route in json.loads(routes.stdout):
        if route.get("prefsrc"):
            return str(ipaddress.IPv4Address(route["prefsrc"]))
    raise ValueError("the interface has no IPv4 default route with a preferred source")


def public_addresses(host, deadline, source=None):
    try:
        return [host] if public_ip(ipaddress.ip_address(host)) else []
    except ValueError:
        pass
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return None
    try:
        if source:
            # Binding the DNS source avoids the desktop's fake-IP DNS interception.
            command = ["dig", "@" + MAINLAND_DNS, "-b", source, host, "A", "+short", "+time=2", "+tries=1"]
        else:
            command = ["getent", "--", "ahosts", host]
        resolved = subprocess.run(command, capture_output=True, text=True, timeout=min(remaining, 3))
        addresses = set()
        for row in resolved.stdout.splitlines():
            if not row.strip():
                continue
            rd = row.split()[0]
            if source and not re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", rd):
                continue
            addresses.add(ipaddress.ip_address(rd))
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return []
    return sorted(str(address) for address in addresses) if addresses and all(map(public_ip, addresses)) else []


def mainland_address(text):
    matched = re.fullmatch(
        r"\s*当前\s*IP\s*[：:]\s*((?:\d{1,3}\.){3}\d{1,3})\s+来自于\s*[：:]\s*(中国(?:\s+[^\r\n]+)?)\s*",
        text,
    )
    if not matched or any(region in matched[2] for region in ("香港", "澳门", "台湾")):
        return None
    try:
        address = ipaddress.IPv4Address(matched[1])
    except ValueError:
        return None
    return address if public_ip(address) else None


def origin_request(url, host, interface, public_hosts, deadline):
    options = ("--ipv4",)
    if interface:
        for ip in (public_hosts.get(host) or [])[:2]:
            remaining = deadline - time.monotonic()
            if remaining < 0.5:
                break
            result = curl("", url, min(4, remaining), options + (
                "--interface", "if!" + interface, "--resolve", f"{host}:443:{ip}",
            ))
            if result and result.returncode == 0:
                return result.stdout
        return ""
    remaining = deadline - time.monotonic()
    if remaining < 0.5:
        return ""
    result = curl("", url, min(5, remaining), options)
    return result.stdout if result and result.returncode == 0 else ""


def verify_mainland_origin(interface, source, deadline):
    hosts = {
        name: [address for address in (public_addresses(name, deadline, source) or [])
               if ipaddress.ip_address(address).version == 4]
        for name in (ORIGIN_HOST, TRACE_HOST)
    }
    response = origin_request(ORIGIN_URL, ORIGIN_HOST, interface, hosts, deadline)
    address = mainland_address(response)
    direct = parse_trace(origin_request(TRACE_URL, TRACE_HOST, interface, hosts, deadline))
    if address is None or direct != (address, MAINLAND):
        return None, {}
    return address, hosts


def write_config(directory, proxies, hosts=None, interface=None):
    with ExitStack() as stack:
        listeners = []
        controller = stack.enter_context(socket.socket())
        controller.bind(("127.0.0.1", 0))
        controller_port = controller.getsockname()[1]
        for name in [*(proxy["name"] for proxy in proxies), "DIRECT"]:
            sock = stack.enter_context(socket.socket())
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
            listeners.append({
                "name": f"probe-{port}", "type": "mixed", "listen": "127.0.0.1",
                "port": port, "proxy": name,
            })
        config = {
            "allow-lan": False,
            "external-controller": f"127.0.0.1:{controller_port}",
            "mode": "rule",
            "log-level": "warning",
            "tun": {"enable": False},
            "ipv6": not interface,
            "hosts": hosts or {},
            "proxies": proxies,
            "listeners": listeners,
            "rules": ["MATCH,REJECT"],
        }
        if interface:
            config["interface-name"] = interface
        path = directory / "config.yaml"
        path.write_text(yaml.safe_dump(config), encoding="utf-8")
        return path, [listener["port"] for listener in listeners], controller_port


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


def native_delay(controller, name, timeout_ms):
    node = urllib.parse.quote(name, safe="")
    query = urllib.parse.urlencode({"url": CLIENT_DELAY_URL, "timeout": timeout_ms, "expected": "204"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(f"http://127.0.0.1:{controller}/proxies/{node}/delay?{query}",
                         timeout=timeout_ms / 1000 + 0.3) as result:
            delay = json.load(result).get("delay")
    except (OSError, ValueError, AttributeError):
        return None
    return delay if type(delay) is int and 0 < delay <= CLIENT_DELAY_MS else None


def check_client_proxy(proxy, port, controller, baseline, deadline):
    result = check_proxy(port, baseline, SECOND_TARGETS, deadline)
    if result is None or result.status != PASS:
        return result
    remaining = int((deadline - time.monotonic()) * 1000)
    if remaining < 500:
        return None
    delay = native_delay(controller, proxy["name"], min(CLIENT_DELAY_MS, remaining))
    if delay is not None:
        return replace(result, client_delay_ms=delay)
    return Observation("client-delay-failed", result.country) if remaining >= CLIENT_DELAY_MS else None


def run_probes(binary, directory, proxies, hosts, baseline, interface, deadline, results):
    log_path = directory / "mihomo.log"
    while proxies and time.monotonic() < deadline - 1:
        config, ports, controller = write_config(directory, proxies, hosts, interface)
        with log_path.open("wb") as log, subprocess.Popen(
            [binary, "-d", str(directory), "-f", str(config)],
            stdin=subprocess.DEVNULL, stdout=log, stderr=log,
        ) as process:
            try:
                if wait_for_port(process, ports[0], min(deadline, time.monotonic() + 3)):
                    control = curl(f"http://127.0.0.1:{ports[-1]}", ORIGIN_URL, 4)
                    if control is None or control.returncode or mainland_address(control.stdout) != baseline:
                        return "隔离 Mihomo 的直连出口与大陆基准不一致"
                    with ThreadPoolExecutor(max_workers=PROBE_WORKERS) as pool:
                        checks = pool.map(
                            lambda proxy, port: check_client_proxy(proxy, port, controller, baseline, deadline - 0.4),
                            proxies, ports[:-1],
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


def probe_exits(binary, proxies, interface=None):
    """Return observations, a batch error if any, and the network context."""
    tools = ("curl", "ip", "dig") if interface else ("curl", "getent")
    if any(shutil.which(name) is None for name in tools):
        return {}, f"验证所需工具未安装：{'、'.join(tools)}", {}

    deadline = time.monotonic() + PROBE_SECONDS
    try:
        source = interface_source(interface) if interface else None
    except (OSError, subprocess.SubprocessError, ValueError):
        return {}, "指定网卡没有可用的直连 IPv4 默认路由", {}
    baseline, origin_hosts = verify_mainland_origin(interface, source, min(deadline, time.monotonic() + 14))
    if baseline is None:
        return {}, "本轮未通过中国大陆直连校准", {}
    context = {
        "baseline_country": MAINLAND, "origin_interface_bound": interface is not None,
        "origin_controls": [ORIGIN_HOST, TRACE_HOST], "second_targets": [target[0] for target in SECOND_TARGETS],
        "client_delay_url": CLIENT_DELAY_URL, "client_delay_timeout_ms": CLIENT_DELAY_MS,
    }

    hosts = {name: addresses for name, addresses in origin_hosts.items() if addresses}
    results = {}
    hostname_list = list(dict.fromkeys(proxy["server"] for proxy in proxies))
    lookup_deadline = min(deadline, time.monotonic() + 8)
    with ThreadPoolExecutor(max_workers=PROBE_WORKERS) as pool:
        addresses = dict(zip(hostname_list, pool.map(
            lambda host: public_addresses(host, lookup_deadline, source), hostname_list,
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
        reason = run_probes(binary, Path(temp_dir), ready, hosts, baseline, interface, deadline, results)
    if reason:
        return {}, reason, {}
    return results, reason, context
