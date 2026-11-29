# -*- coding: utf-8 -*-
"""Collect public subscription nodes and build country groups for Clash."""
import argparse
import base64
import binascii
import csv
import hashlib
import ipaddress
import json
import math
import os
import re
import sys
import time
import urllib.parse
import urllib.request
from collections import Counter, defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from functools import cached_property
from http.client import HTTPException
from pathlib import Path
from statistics import median

import yaml

from quality import (
    CONFIRM_AFTER, MAINLAND, PASS, RETRY_AFTER,
    load_state, qualified_exit, recent_passes, record_check,
)
from verify_exits import CLIENT_DELAY_MS, CLIENT_DELAY_URL, ORIGIN_UNAVAILABLE, PROBE_LIMIT, probe_exits

sys.stdout.reconfigure(encoding="utf-8")
BJT = timezone(timedelta(hours=8))
UA = {"User-Agent": "Mozilla/5.0 (proxy-pool aggregator)"}
MAX_FEED_BYTES = 12 * 1024 * 1024


class QuotedStringDumper(yaml.SafeDumper):
    """Quote numeric-looking strings so Mihomo does not parse them as numbers."""


def _represent_string(dumper, data):
    style = "'" if re.fullmatch(r"[0-9]+", data) else None
    return dumper.represent_scalar("tag:yaml.org,2002:str", data, style=style)


QuotedStringDumper.add_representer(str, _represent_string)

# ---------- 抓取 ----------

def fetch(url):
    try:
        req = urllib.request.Request(url, headers=UA)
        with urllib.request.urlopen(req, timeout=12) as response:
            data = response.read(MAX_FEED_BYTES + 1)
        if len(data) > MAX_FEED_BYTES:
            raise ValueError("feed exceeds size limit")
        return data.decode("utf-8", errors="replace")
    except (OSError, ValueError, HTTPException) as error:
        print(f"  抓取失败 {url}: {error}")
        return ""

# ---------- clash 配置解析 ----------

def load_clash_proxies(text):
    try:
        data = yaml.safe_load(text)
        proxies = (data or {}).get("proxies") or []
        return [p for p in proxies if isinstance(p, dict)]
    except Exception:
        pass
    proxies, in_section = [], False
    for line in text.splitlines():
        if re.match(r"^proxies\s*:", line):
            in_section = True
            continue
        if in_section and re.match(r"^[A-Za-z-]+\s*:", line) and not line.startswith(" "):
            break
        if in_section:
            m = re.match(r"^\s*-\s*(\{.*\})\s*$", line)
            if m:
                try:
                    p = yaml.safe_load(m.group(1))
                    if isinstance(p, dict):
                        proxies.append(p)
                except Exception:
                    continue
    return proxies

# ---------- 分享链接解析（-> clash 代理） ----------

def b64pad(s):
    s = s.strip().replace("\n", "").replace("\r", "")
    return s + "=" * (-len(s) % 4)

def b64d(s):
    return base64.urlsafe_b64decode(b64pad(s)).decode("utf-8", errors="replace")

def parse_query(qs):
    return {k: v[0] for k, v in urllib.parse.parse_qs(qs).items()}

def conv_vmess(link):
    cfg = json.loads(b64d(link[len("vmess://"):]))
    p = {"name": cfg.get("ps") or "vmess", "type": "vmess",
         "server": cfg.get("add"), "port": int(cfg.get("port")),
         "uuid": cfg.get("id"), "alterId": int(cfg.get("aid") or 0),
         "cipher": cfg.get("scy") or "auto", "udp": True}
    if (cfg.get("tls") or "").lower() == "tls":
        p["tls"] = True
        p["skip-cert-verify"] = True
        if cfg.get("sni"):
            p["servername"] = cfg["sni"]
    net = cfg.get("net") or "tcp"
    if net == "ws":
        p["network"] = "ws"
        ws = {"path": cfg.get("path") or "/"}
        if cfg.get("host"):
            ws["headers"] = {"Host": cfg["host"]}
        p["ws-opts"] = ws
    elif net != "tcp":
        p["network"] = net
    return p

def conv_vless(link):
    u = urllib.parse.urlsplit(link)
    q = parse_query(u.query)
    sec = q.get("security", "none")
    p = {"name": urllib.parse.unquote(u.fragment) or "vless", "type": "vless",
         "server": u.hostname, "port": u.port, "uuid": u.username, "udp": True}
    if q.get("flow"):
        p["flow"] = q["flow"]
    if sec in ("tls", "reality"):
        p["tls"] = True
        p["skip-cert-verify"] = True
        if q.get("sni"):
            p["servername"] = q["sni"]
        if q.get("fp"):
            p["client-fingerprint"] = q["fp"]
        if sec == "reality":
            ro = {}
            if q.get("pbk"):
                ro["public-key"] = q["pbk"]
            if q.get("sid"):
                ro["short-id"] = q["sid"]
            p["reality-opts"] = ro
    ntype = q.get("type", "tcp")
    if ntype == "ws":
        p["network"] = "ws"
        ws = {"path": q.get("path", "/")}
        if q.get("host"):
            ws["headers"] = {"Host": q["host"]}
        p["ws-opts"] = ws
    elif ntype != "tcp":
        p["network"] = ntype
    return p

def conv_trojan(link):
    u = urllib.parse.urlsplit(link)
    q = parse_query(u.query)
    p = {"name": urllib.parse.unquote(u.fragment) or "trojan", "type": "trojan",
         "server": u.hostname, "port": u.port,
         "password": urllib.parse.unquote(u.username or ""),
         "udp": True, "skip-cert-verify": True}
    if q.get("sni"):
        p["sni"] = q["sni"]
    if q.get("type") == "ws":
        p["network"] = "ws"
        ws = {"path": q.get("path", "/")}
        if q.get("host"):
            ws["headers"] = {"Host": q["host"]}
        p["ws-opts"] = ws
    return p

def conv_ss(link):
    body = link[len("ss://"):]
    frag = ""
    if "#" in body:
        body, frag = body.split("#", 1)
    plugin = ""
    if "/?" in body:
        body, q = body.split("/?", 1)
        plugin = parse_query(q).get("plugin", "")
    if "@" not in body:
        body = b64d(body)
    userinfo, hostport = body.rsplit("@", 1)
    if ":" not in userinfo:
        userinfo = b64d(userinfo)
    if ":" not in userinfo:
        raise ValueError("invalid ss userinfo")
    method, password = userinfo.split(":", 1)
    method = urllib.parse.unquote(method)
    password = urllib.parse.unquote(password)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9+._-]*", method):
        raise ValueError("invalid ss cipher")
    host, port = hostport.rsplit(":", 1)
    p = {"name": urllib.parse.unquote(frag) or "ss", "type": "ss",
         "server": host, "port": int(port), "cipher": method,
         "password": password, "udp": True}
    if plugin:
        p["plugin"] = "obfs"
        p["plugin-opts"] = {"mode": "http"}
    return p

def conv_hy2(link):
    u = urllib.parse.urlsplit(link)
    q = parse_query(u.query)
    p = {"name": urllib.parse.unquote(u.fragment) or "hysteria2", "type": "hysteria2",
         "server": u.hostname, "port": u.port,
         "password": urllib.parse.unquote(u.username or ""),
         "skip-cert-verify": True}
    if q.get("sni"):
        p["sni"] = q["sni"]
    return p

CONVERTERS = {"vmess": conv_vmess, "vless": conv_vless, "trojan": conv_trojan,
              "ss": conv_ss, "hysteria2": conv_hy2, "hy2": conv_hy2}

def load_share_links(text):
    try:
        decoded = b64d(text)
        if "://" not in decoded:
            decoded = text
    except Exception:
        decoded = text
    decoded = decoded.replace("&amp;", "&")  # 部分源内容被 HTML 转义
    proxies = []
    for line in decoded.splitlines():
        line = line.strip()
        if not line or "://" not in line:
            continue
        scheme = line.split("://", 1)[0].lower()
        conv = CONVERTERS.get(scheme)
        if not conv:
            continue
        try:
            p = conv(line)
            if p.get("server") and p.get("port"):
                proxies.append(p)
        except Exception:
            continue
    return proxies

# ---------- 反向转换（clash 代理 -> 分享链接，给 v2rayN） ----------

def b64e(s, urlsafe=False, strip_pad=False):
    raw = s.encode("utf-8")
    out = (base64.urlsafe_b64encode(raw) if urlsafe else base64.b64encode(raw)).decode()
    return out.rstrip("=") if strip_pad else out

def q(s):
    return urllib.parse.quote(str(s), safe="")

def uri_host(p):
    host = p["server"]
    return f"[{host}]" if ":" in host else host

def link_ss(p):
    ui = b64e(f"{p['cipher']}:{p['password']}", urlsafe=True, strip_pad=True)
    extra = ""
    if p.get("plugin"):
        opts = p.get("plugin-opts") or {}
        pl = f"obfs-local;obfs={opts.get('mode','http')}"
        if opts.get("host"):
            pl += f";obfs-host={opts['host']}"
        extra = "/?plugin=" + q(pl)
    return f"ss://{ui}@{uri_host(p)}:{p['port']}{extra}#{q(p['name'])}"

def link_ssr(p):
    pwd = b64e(p["password"], urlsafe=True, strip_pad=True)
    remarks = b64e(p["name"], urlsafe=True, strip_pad=True)
    core = f"{p['server']}:{p['port']}:{p.get('protocol','origin')}:{p['cipher']}:{p.get('obfs','plain')}:{pwd}/?remarks={remarks}"
    return "ssr://" + b64e(core, urlsafe=True, strip_pad=True)

def link_vmess(p):
    j = {"v": "2", "ps": p["name"], "add": p["server"], "port": str(p["port"]),
         "id": p["uuid"], "aid": str(p.get("alterId", 0)),
         "scy": p.get("cipher", "auto"), "net": p.get("network", "tcp"),
         "type": "none", "host": "", "path": "", "tls": "tls" if p.get("tls") else ""}
    if p.get("servername"):
        j["sni"] = p["servername"]
    ws = p.get("ws-opts") or {}
    if p.get("network") == "ws":
        j["path"] = ws.get("path", "/")
        j["host"] = (ws.get("headers") or {}).get("Host", "")
    return "vmess://" + b64e(json.dumps(j, ensure_ascii=False))

def link_vless(p):
    params = {}
    if p.get("tls"):
        ro = p.get("reality-opts") or {}
        params["security"] = "reality" if ro else "tls"
        if p.get("servername"):
            params["sni"] = p["servername"]
        if p.get("client-fingerprint"):
            params["fp"] = p["client-fingerprint"]
        if p.get("flow"):
            params["flow"] = p["flow"]
        if ro.get("public-key"):
            params["pbk"] = ro["public-key"]
        if ro.get("short-id"):
            params["sid"] = ro["short-id"]
    else:
        params["security"] = "none"
    net = p.get("network", "tcp")
    params["type"] = net
    if net == "ws":
        ws = p.get("ws-opts") or {}
        params["path"] = ws.get("path", "/")
        host = (ws.get("headers") or {}).get("Host")
        if host:
            params["host"] = host
    qs = "&".join(f"{k}={q(v)}" for k, v in params.items())
    return f"vless://{p['uuid']}@{uri_host(p)}:{p['port']}?{qs}#{q(p['name'])}"

def link_trojan(p):
    params = {"allowInsecure": "1"}
    if p.get("sni"):
        params["sni"] = p["sni"]
    if p.get("network") == "ws":
        ws = p.get("ws-opts") or {}
        params["type"] = "ws"
        params["path"] = ws.get("path", "/")
        host = (ws.get("headers") or {}).get("Host")
        if host:
            params["host"] = host
    qs = "&".join(f"{k}={q(v)}" for k, v in params.items())
    return f"trojan://{q(p['password'])}@{uri_host(p)}:{p['port']}?{qs}#{q(p['name'])}"

def link_hy2(p):
    qs = "insecure=1"
    if p.get("sni"):
        qs += f"&sni={q(p['sni'])}"
    return f"hysteria2://{q(p['password'])}@{uri_host(p)}:{p['port']}?{qs}#{q(p['name'])}"

LINKERS = {"ss": link_ss, "ssr": link_ssr, "vmess": link_vmess,
           "vless": link_vless, "trojan": link_trojan, "hysteria2": link_hy2}

# ---------- 校验 ----------

REQUIRED = {"ss": ["server", "port", "cipher", "password"],
            "ssr": ["server", "port", "cipher", "password", "protocol", "obfs"],
            "vmess": ["server", "port", "uuid"], "vless": ["server", "port", "uuid"],
            "trojan": ["server", "port", "password"], "hysteria2": ["server", "port", "password"],
            "hysteria": ["server", "port"], "tuic": ["server", "port", "uuid", "password"],
            "socks5": ["server", "port"], "http": ["server", "port"],
            "anytls": ["server", "port", "password"],
            "snell": ["server", "port", "psk"],
            "wireguard": ["server", "port", "public-key", "private-key"],
            "openvpn": ["server", "port", "proto", "ca"]}

SS_CIPHERS = {
    "none", "rc4-md5",
    "aes-128-cfb", "aes-192-cfb", "aes-256-cfb",
    "aes-128-ctr", "aes-192-ctr", "aes-256-ctr",
    "aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
    "chacha20", "chacha20-ietf", "xchacha20",
    "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
}

def valid(p):
    t = str(p.get("type", "")).lower()
    if t not in REQUIRED or not all(p.get(k) not in (None, "") for k in REQUIRED[t]):
        return False
    if {"dialer-proxy", "interface-name", "routing-mark"} & p.keys():
        return False
    host = str(p["server"]).strip().lower().strip("[]").rstrip(".")
    if "%" in host:
        return False
    try:
        address = ipaddress.ip_address(host)
        if not address.is_global or address.is_multicast:
            return False
    except ValueError:
        if not re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z0-9-]*[a-z][a-z0-9-]*", host):
            return False
        if host.endswith((".localhost", ".local", ".lan", ".internal", ".home.arpa")):
            return False
    p["server"] = host
    p["type"] = t
    try:
        port = int(p.get("port"))
        if not (1 <= port <= 65535):
            return False
        p["port"] = port
    except Exception:
        return False
    if t == "ss":
        cipher = str(p.get("cipher", ""))
        if cipher not in SS_CIPHERS:
            return False
        if cipher.startswith("2022-blake3-"):
            expected = {
                "2022-blake3-aes-128-gcm": 16,
                "2022-blake3-aes-256-gcm": 32,
                "2022-blake3-chacha20-poly1305": 32,
            }.get(cipher)
            if expected:
                keys = urllib.parse.unquote(str(p.get("password", ""))).split(":")
                if not 1 <= len(keys) <= 2:
                    return False
                for key in keys:
                    try:
                        decoded = base64.b64decode(
                            key.replace("-", "+").replace("_", "/"), validate=True
                        )
                    except Exception:
                        return False
                    if len(decoded) != expected:
                        return False
    return True

# ---------- 国家识别 ----------

CC_NAME = {
    "HK": "香港", "TW": "台湾", "MO": "澳门", "JP": "日本", "SG": "新加坡", "KR": "韩国",
    "US": "美国", "CA": "加拿大", "GB": "英国", "DE": "德国", "FR": "法国", "NL": "荷兰",
    "RU": "俄罗斯", "IN": "印度", "TR": "土耳其", "TH": "泰国", "VN": "越南", "MY": "马来西亚",
    "PH": "菲律宾", "ID": "印尼", "UA": "乌克兰", "GR": "希腊", "PL": "波兰", "NO": "挪威",
    "SE": "瑞典", "FI": "芬兰", "RO": "罗马尼亚", "LV": "拉脱维亚", "LT": "立陶宛", "ES": "西班牙",
    "IT": "意大利", "BR": "巴西", "AR": "阿根廷", "MX": "墨西哥", "CL": "智利", "EG": "埃及",
    "ZA": "南非", "AE": "阿联酋", "SA": "沙特", "IL": "以色列", "IR": "伊朗", "PK": "巴基斯坦",
    "KZ": "哈萨克斯坦", "CH": "瑞士", "AT": "奥地利", "BE": "比利时", "IE": "爱尔兰", "PT": "葡萄牙",
    "CZ": "捷克", "HU": "匈牙利", "DK": "丹麦", "NZ": "新西兰", "AU": "澳大利亚", "IS": "冰岛",
    "LU": "卢森堡", "EE": "爱沙尼亚", "BG": "保加利亚", "HR": "克罗地亚", "RS": "塞尔维亚",
    "CO": "哥伦比亚", "PE": "秘鲁", "PA": "巴拿马", "UY": "乌拉圭", "VE": "委内瑞拉", "KH": "柬埔寨",
    "MM": "缅甸", "NP": "尼泊尔", "BD": "孟加拉", "LK": "斯里兰卡", "MN": "蒙古", "LA": "老挝",
    "MT": "马耳他", "CY": "塞浦路斯", "MD": "摩尔多瓦", "AM": "亚美尼亚", "AZ": "阿塞拜疆",
    "GE": "格鲁吉亚", "BY": "白俄罗斯", "NG": "尼日利亚", "KE": "肯尼亚", "MA": "摩洛哥",
    "QA": "卡塔尔", "KW": "科威特", "EC": "厄瓜多尔", "BO": "玻利维亚", "PY": "巴拉圭",
    "CU": "古巴", "CN": "中国", "SC": "塞舌尔", "MU": "毛里求斯", "SK": "斯洛伐克",
    "SI": "斯洛文尼亚", "MK": "北马其顿", "AL": "阿尔巴尼亚", "DZ": "阿尔及利亚",
    "TN": "突尼斯", "IQ": "伊拉克", "JO": "约旦", "LB": "黎巴嫩", "BH": "巴林",
    "OM": "阿曼", "UZ": "乌兹别克斯坦", "KG": "吉尔吉斯斯坦", "TJ": "塔吉克斯坦",
    "TM": "土库曼斯坦", "BN": "文莱", "PR": "波多黎各", "DO": "多米尼加", "GT": "危地马拉",
    "CR": "哥斯达黎加", "TT": "特立尼达和多巴哥", "IM": "马恩岛", "JE": "泽西岛",
    "GG": "根西岛", "GI": "直布罗陀", "AD": "安道尔", "LI": "列支敦士登", "MC": "摩纳哥",
    "SM": "圣马力诺", "VA": "梵蒂冈", "FO": "法罗群岛", "GL": "格陵兰", "PF": "法属波利尼西亚",
}
CN_TO_CC = {v: k for k, v in CC_NAME.items()}
CN_TO_CC.update({"美國": "US", "台灣": "TW", "韓國": "KR", "俄羅斯": "RU", "英國": "GB",
                 "德國": "DE", "法國": "FR", "澳洲": "AU", "荷蘭": "NL", "泰國": "TH",
                 "馬來西亞": "MY", "菲律賓": "PH", "印度尼西亚": "ID", "烏克蘭": "UA",
                 "希臘": "GR", "波蘭": "PL", "芬蘭": "FI", "羅馬尼亞": "RO", "阿聯酋": "AE",
                 "新西蘭": "NZ", "澳門": "MO", "冰島": "IS", "盧森堡": "LU", "愛爾蘭": "IE",
                 "比利时": "BE", "丹麥": "DK", "哈薩克斯坦": "KZ"})
_CN_KEYS = sorted(CN_TO_CC.keys(), key=len, reverse=True)

COUNTRY_CODES = set("""
AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN
BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ
DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL
GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM
JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME
MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP
NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD
SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO
TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW
""".split())

FLAG_RE = re.compile(r"[\U0001F1E6-\U0001F1FF]{2}")
PREFIX_RE = re.compile(r"^(?:\[[^\]]*\]\s*|#\d+\s*)+")
ISO_RE = re.compile(r"^([A-Z]{2})(?=$|[-_\s|0-9])")
ARROW_RE = re.compile(r"→|->|➜")
EGRESS_LABEL_RE = re.compile(
    rf"^(?:#\d+\s+)?{FLAG_RE.pattern} ([A-Z]{{2}})"
    rf"(?:\s*→\s*{FLAG_RE.pattern} ([A-Z]{{2}}))?(?:\s*\||$)"
)


def flag_of(cc):
    return "".join(chr(0x1F1E6 + ord(char) - ord("A")) for char in cc)


def cc_from_flag(flag):
    return "".join(chr(ord(char) - 0x1F1E6 + ord("A")) for char in flag)


def upstream_exit_cc(name):
    match = EGRESS_LABEL_RE.match(name)
    if match:
        cc = match[2] or match[1]
        if cc in COUNTRY_CODES:
            return cc
    return None


def detect_cc(name):
    label = ARROW_RE.split(PREFIX_RE.sub("", name.split("|", 1)[0]).strip())[-1].strip()
    flags = {cc_from_flag(flag) for flag in FLAG_RE.findall(label)}
    if flags:
        return next(iter(flags)) if len(flags) == 1 and flags <= COUNTRY_CODES else None

    match = ISO_RE.match(label)
    if match and match[1] in COUNTRY_CODES:
        return match[1]
    for chinese in _CN_KEYS:
        if chinese in label:
            return CN_TO_CC[chinese]
    return None


def source_urls():
    return [
        # Quality-first sources with their own real connectivity checks.
        ("onlyactions", "share",
         ["https://raw.githubusercontent.com/onlyactions/proxy-scanner/main/subs/all.txt",
          "https://cdn.jsdelivr.net/gh/onlyactions/proxy-scanner@main/subs/all.txt"]),
        ("zueston", "clash",
         ["https://raw.githubusercontent.com/zueston/proxy-hub/main/out/clash.yaml",
          "https://cdn.jsdelivr.net/gh/zueston/proxy-hub@main/out/clash.yaml"]),
        ("shifeiquan", "clash",
         ["https://cdn.jsdelivr.net/gh/shifeiquan520/shifeiquan3@main/output/clash.yaml",
          "https://raw.githubusercontent.com/shifeiquan520/shifeiquan3/main/output/clash.yaml"]),
        ("snakem982", "clash",
         ["https://cdn.jsdelivr.net/gh/snakem982/proxypool@main/source/clash-meta-2.yaml",
          "https://raw.githubusercontent.com/snakem982/proxypool/main/source/clash-meta-2.yaml"]),
        ("0xRadikal", "share",
         ["https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/verified/configs_base64.txt",
          "https://gh-proxy.com/raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs_base64.txt",
          "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs_base64.txt"]),
        ("nodesradar", "clash",
         ["https://radarhub.top/clash.yaml"]),
        ("735754647", "clash",
         ["https://735754647.github.io/Free-Nodes/clash.yaml"]),
        ("learnLi", "clash",
         ["https://github.com/learnLi/free-nodes/releases/latest/download/list.meta.cn.yml",
          "https://raw.githubusercontent.com/learnLi/free-nodes/output/list.meta.cn.yml"]),
        ("FastNodes", "share",
         ["https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/verified.txt"]),
        # Turkey-only supplements from larger raw pools.
        ("Barabama", "clash",
         ["https://cdn.jsdelivr.net/gh/Barabama/FreeNodes@main/nodes/merged.yaml",
          "https://raw.githubusercontent.com/Barabama/FreeNodes/refs/heads/main/nodes/merged.yaml"]),
        ("anaer", "clash",
         ["https://cdn.jsdelivr.net/gh/anaer/Sub@main/clash.yaml",
          "https://raw.githubusercontent.com/anaer/Sub/main/clash.yaml"]),
        ("MhdiTaheri", "share",
         ["https://cdn.jsdelivr.net/gh/MhdiTaheri/V2rayCollector@main/sub/mix",
          "https://raw.githubusercontent.com/MhdiTaheri/V2rayCollector/main/sub/mix"]),
    ]


SOURCE_COUNTRY_FILTERS = {
    "Barabama": {"TR"},
    "anaer": {"TR"},
    "MhdiTaheri": {"TR"},
}
FASTNODES_ROOT = "https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/countries"
FASTNODES_INDEX = "https://api.github.com/repos/rtwo2/FastNodes/contents/sub/countries?ref=outputs"
ONLYACTIONS_ROOT = "https://raw.githubusercontent.com/onlyactions/proxy-scanner/main/subs/by-country"
ONLYACTIONS_INDEX = "https://api.github.com/repos/onlyactions/proxy-scanner/contents/subs/by-country"
VPN_GATE_URL = "https://www.vpngate.net/api/iphone/"
PROXYSCRAPE_API = "https://api.proxyscrape.com/v4/free-proxy-list/get"
PROXYSCRAPE = "ProxyScrape"
MAINLAND_FEED = -1
UPSTREAM_EXIT = 0
UPSTREAM_LABEL = 1
CANDIDATE_ONLY = 2
MAX_REGION_NODES = 3
PRIORITY_REGION_PROBES = 4
SUPPLEMENT_REGION_LIMIT = 8
SUPPLEMENT_NODE_LIMIT = 12
PRIORITY_REGIONS = ("TR", "ID")
PREFERRED_GROUPS = ("HK", "TW", "JP", "SG", "KR", "US")


@dataclass
class Candidate:
    proxy: dict
    source: str
    country: str | None
    evidence: int

    @cached_property
    def key(self):
        config = {k: v for k, v in self.proxy.items() if k != "name"}
        return hashlib.sha256(yaml.safe_dump(config).encode("utf-8")).hexdigest()[:24]


def load_feed(source):
    name, kind, urls = source
    parse = load_clash_proxies if kind == "clash" else load_share_links
    for url in urls:
        nodes = [proxy for proxy in parse(fetch(url)) if valid(proxy)]
        if nodes:
            return name, nodes
    return name, []


def add_candidates(candidates, source, proxies, country_hint=None):
    for proxy in proxies:
        name = str(proxy.get("name") or "").strip()
        explicit_exit = upstream_exit_cc(name) if source == "onlyactions" else None
        country = country_hint or explicit_exit or detect_cc(name)
        if source in SOURCE_COUNTRY_FILTERS and country not in SOURCE_COUNTRY_FILTERS[source]:
            continue
        evidence = UPSTREAM_LABEL
        if source == "learnLi":
            evidence = MAINLAND_FEED
        elif (source == "onlyactions" and country_hint) or explicit_exit:
            evidence = UPSTREAM_EXIT
        elif country_hint or not country or source in SOURCE_COUNTRY_FILTERS:
            evidence = CANDIDATE_ONLY
        candidate = Candidate(proxy, source, country, evidence)
        previous = candidates.get(candidate.key)
        if previous is None or evidence < previous.evidence:
            candidates[candidate.key] = candidate


def proxy_scrape_nodes(text, country):
    try:
        data = json.loads(text)
    except ValueError:
        return []
    rows = data.get("proxies") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        return []

    def number(value, default):
        if type(value) is int or (type(value) is float and math.isfinite(value)):
            return value
        return default

    ranked = []
    for row in rows:
        if not isinstance(row, dict) or row.get("alive") is not True or row.get("ssl") is not True:
            continue
        protocol = row.get("protocol")
        location = row.get("ip_data")
        if protocol not in ("http", "socks5"):
            continue
        if not isinstance(location, dict) or location.get("countryCode") != country:
            continue
        try:
            address = ipaddress.ip_address(row.get("ip"))
        except ValueError:
            continue
        proxy = {"type": protocol, "server": str(address), "port": row.get("port")}
        if valid(proxy):
            score = (
                protocol != "socks5", -number(row.get("uptime"), 0),
                number(row.get("timeout"), float("inf")), str(address), proxy["port"],
            )
            ranked.append((score, proxy))
    return [proxy for _, proxy in sorted(ranked, key=lambda entry: entry[0])]


def load_proxy_scrape(country):
    query = urllib.parse.urlencode({
        "request": "display_proxies", "proxy_format": "protocolipport",
        "format": "json", "country": country.lower(),
    })
    return proxy_scrape_nodes(fetch(f"{PROXYSCRAPE_API}?{query}"), country)


def load_candidates():
    candidates = {}
    with ThreadPoolExecutor(max_workers=8) as pool:
        priority_feeds = {cc: pool.submit(load_proxy_scrape, cc) for cc in PRIORITY_REGIONS}
        for source, nodes in pool.map(load_feed, source_urls()):
            add_candidates(candidates, source, nodes)
            print(f"[{source}] 格式有效的候选 {len(nodes)} 条")
        for cc, download in priority_feeds.items():
            nodes = download.result()
            add_candidates(candidates, PROXYSCRAPE, nodes, country_hint=cc)
            print(f"[{PROXYSCRAPE}/{cc}] 格式有效的候选 {len(nodes)} 条")
    return candidates


def country_index(url):
    try:
        entries = json.loads(fetch(url))
    except (ValueError, OSError):
        return set()
    if not isinstance(entries, list):
        return set()
    return {
        entry["name"][:2] for entry in entries
        if isinstance(entry, dict) and re.fullmatch(r"[A-Z]{2}\.txt", str(entry.get("name", "")))
    } & COUNTRY_CODES


def vpn_gate_proxy(row):
    try:
        profile = base64.b64decode(row[14], validate=True).decode("utf-8", errors="replace")
    except (ValueError, binascii.Error):
        return None
    remote = re.search(r"^remote\s+(\S+)\s+(\d+)", profile, re.M)
    protocol = re.search(r"^proto\s+(tcp(?:-client)?|udp)\s*$", profile, re.M)
    if not remote or not protocol:
        return None
    proxy = {
        "type": "openvpn", "server": remote[1], "port": int(remote[2]),
        "proto": protocol[1].removesuffix("-client"),
    }
    for field in ("cipher", "auth", "remote-cert-tls"):
        match = re.search(rf"^{field}[ \t]+(\S+)", profile, re.M)
        if match:
            proxy[field] = match[1]
    for tag in ("ca", "cert", "key", "tls-auth", "tls-crypt"):
        match = re.search(rf"<{tag}>\s*(.*?)\s*</{tag}>", profile, re.S)
        if match:
            proxy[tag] = match[1] + "\n"
    direction = re.search(r"^key-direction[ \t]+([01])\s*$", profile, re.M)
    if direction:
        proxy["key-direction"] = int(direction[1])
    return proxy if valid(proxy) else None


def vpn_gate_candidates(text):
    by_country = defaultdict(list)
    for row in csv.reader(text.splitlines()):
        if len(row) < 15 or row[6] not in COUNTRY_CODES or len(by_country.get(row[6], ())) >= 2:
            continue
        if proxy := vpn_gate_proxy(row):
            by_country[row[6]].append(proxy)
    return by_country


def supplement_sparse_regions(candidates, focus, state, now):
    with ThreadPoolExecutor(max_workers=3) as pool:
        primary_index = pool.submit(country_index, ONLYACTIONS_INDEX)
        fast_index = pool.submit(country_index, FASTNODES_INDEX)
        gate_fetch = pool.submit(fetch, VPN_GATE_URL)
        primary = primary_index.result()
        fast = fast_index.result()
        gate = vpn_gate_candidates(gate_fetch.result())

    live = Counter(
        result["country"] for key in candidates
        if (result := qualified_exit(state.get(key, {}), now))
    )
    codes = primary | fast | gate.keys()
    held = [
        record["hint"] or result["country"]
        for key, record in state.items()
        if key not in candidates and (result := qualified_exit(record, now, preview=True))
    ]
    pending = list(dict.fromkeys(cc for cc in held if cc in codes))
    rotation = now // RETRY_AFTER
    rest = sorted(codes - set(focus) - set(pending), key=lambda cc: (
        live[cc], cc not in primary, hashlib.sha256(f"{rotation}-{cc}".encode()).digest(),
    ))
    selected = list(dict.fromkeys(pending + list(focus) + [
        cc for cc in rest if live[cc] < MAX_REGION_NODES
    ]))[:SUPPLEMENT_REGION_LIMIT]
    jobs = []
    for cc in selected:
        if cc in primary or (not primary and cc in focus):
            jobs.append((("onlyactions", cc), "share", [f"{ONLYACTIONS_ROOT}/{cc}.txt"]))
        if cc in fast or (not fast and cc in focus):
            jobs.append((("FastNodes/by-country", cc), "share", [f"{FASTNODES_ROOT}/{cc}.txt"]))
        if cc in gate:
            add_candidates(candidates, "VPN Gate", gate[cc], country_hint=cc)
    with ThreadPoolExecutor(max_workers=8) as pool:
        for (source, cc), nodes in pool.map(load_feed, jobs):
            add_candidates(candidates, source, nodes[:SUPPLEMENT_NODE_LIMIT], country_hint=cc)
    return selected


def retain_verified_candidates(candidates, state, now, profile):
    if not state or not profile.is_file():
        return
    for proxy in load_clash_proxies(profile.read_text(encoding="utf-8")):
        if not valid(proxy):
            continue
        candidate = Candidate(proxy, "", None, CANDIDATE_ONLY)
        record = state.get(candidate.key, {})
        if (record.get("source") != PROXYSCRAPE and candidate.key not in candidates
                and (last := qualified_exit(record, now, preview=True))):
            candidate.source = record["source"]
            candidate.country = last["country"]
            candidates[candidate.key] = candidate


def choose_probes(candidates, state, now, focus, limit):
    covered = Counter()
    maintenance = []
    pending = defaultdict(list)
    for candidate in candidates.values():
        record = state.get(candidate.key, {})
        passes = recent_passes(record, now)
        ready = qualified_exit(record, now)
        if ready:
            covered[ready["country"]] += 1
        checks = record.get("checks", [])
        min_wait = CONFIRM_AFTER if passes and not ready else RETRY_AFTER
        if checks and now - checks[-1]["at"] < min_wait:
            continue
        if passes:
            maintenance.append((passes[0]["at"], candidate))
        else:
            pending[candidate.country].append(candidate)

    for nodes in pending.values():
        nodes.sort(key=lambda node: (node.evidence, bool(state.get(node.key))))
    focus_order = {cc: index for index, cc in enumerate(focus)}
    ordered = sorted(pending, key=lambda cc: (
        covered[cc] > 0, focus_order.get(cc, len(focus)), cc is None,
        pending[cc][0].evidence, cc or "",
    ))
    maintenance.sort(key=lambda item: (item[1].country not in focus_order, item[0]))
    selected, used_hosts = [], set()

    def add(candidate):
        host = candidate.proxy["server"]
        if host not in used_hosts:
            selected.append(candidate)
            used_hosts.add(host)

    # Reserve one third for new candidates, taking a pass across countries first.
    maintenance_budget = limit - max(1, (limit + 2) // 3)
    for _, candidate in maintenance:
        if len(selected) >= maintenance_budget:
            break
        add(candidate)
    for cc in focus:
        focused = pending.get(cc, [])
        supplement = [node for node in focused if node.source == PROXYSCRAPE]
        distinct_protocols = {}
        for node in supplement:
            distinct_protocols.setdefault(node.proxy["type"], node)
        seed = list(distinct_protocols.values())
        for node in focused:
            if len(seed) >= PRIORITY_REGION_PROBES:
                break
            if node not in seed:
                seed.append(node)
        for candidate in seed:
            if len(selected) >= limit:
                break
            add(candidate)
            focused.remove(candidate)
    queue = deque(deque(pending[cc]) for cc in ordered if pending[cc])
    while queue and len(selected) < limit:
        region = queue.popleft()
        add(region.popleft())
        if region:
            queue.append(region)
    for _, candidate in maintenance:
        if len(selected) >= limit:
            break
        add(candidate)
    return selected


def verify_candidates(candidates, args, state, now):
    chosen = choose_probes(candidates, state, now, args.prioritize, args.probe_limit)
    start = time.monotonic()
    results, reason, context = probe_exits(args.mihomo, [
        {**candidate.proxy, "name": candidate.key} for candidate in chosen
    ], args.probe_interface)
    if context.get("baseline_country") != MAINLAND:
        print(reason or "验证出口未确认为中国大陆")
        raise SystemExit(ORIGIN_UNAVAILABLE)
    outcomes = Counter()
    sources = defaultdict(Counter)
    corrected = []
    checked_at = int(time.time())
    for candidate in chosen:
        observation = results.get(candidate.key)
        if observation is None:
            continue
        status, country = observation.status, observation.country
        if country not in COUNTRY_CODES:
            status = "trace-failed" if status == PASS else status
            country = None
        if status == PASS and candidate.country != country:
            corrected.append({"hint": candidate.country, "exit": country, "source": candidate.source})
        if candidate.source == PROXYSCRAPE and country not in (None, candidate.country):
            status = "wrong-country"
        check = {"status": status, "country": country, "at": checked_at, "origin": MAINLAND}
        if status == PASS:
            check.update({"network": observation.network, "latency_ms": observation.latency_ms,
                          "client_delay_ms": observation.client_delay_ms})
        record_check(state, candidate.key, candidate.source, check, candidate.country)
        outcomes[status] += 1
        sources[candidate.source][status] += 1
    summary = {
        **context, "scheduled": len(chosen), "attempted": len(results),
        "passed": outcomes[PASS], "outcomes": dict(outcomes), "sources": dict(sources),
        "reclassified": corrected,
        "elapsed_seconds": round(time.monotonic() - start, 2),
    }
    if reason:
        summary["batch_error"] = reason
    write_output(args.probe_state, json.dumps(state, sort_keys=True, separators=(",", ":")) + "\n")
    return summary


def regional_nodes(candidates, state, now, preview=False):
    regions = defaultdict(list)
    for candidate in candidates.values():
        record = state.get(candidate.key, {})
        current = qualified_exit(record, now, preview)
        if current is None:
            continue
        passes = recent_passes(record, now)
        score = (
            -len(passes) / len(record["checks"]), -current["at"],
            median(check["latency_ms"] for check in passes), candidate.key,
        )
        regions[current["country"]].append((score, candidate, current["network"]))

    order = sorted(regions, key=lambda cc: (
        PREFERRED_GROUPS.index(cc) if cc in PREFERRED_GROUPS else len(PREFERRED_GROUPS), cc,
    ))
    selected = {}
    for cc in order:
        hosts, networks = set(), set()
        nodes, backups = [], []
        for _, candidate, network in sorted(regions[cc]):
            host = candidate.proxy["server"]
            if host in hosts:
                continue
            if network in networks:
                backups.append(candidate)
                continue
            nodes.append(candidate)
            hosts.add(host)
            networks.add(network)
            if len(nodes) == MAX_REGION_NODES:
                break
        for candidate in backups:
            if len(nodes) == MAX_REGION_NODES:
                break
            host = candidate.proxy["server"]
            if host not in hosts:
                nodes.append(candidate)
                hosts.add(host)
        selected[cc] = nodes
    return selected


def write_output(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    staged = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    staged.write_text(data, encoding="utf-8")
    staged.replace(path)


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=Path("."))
    parser.add_argument("--mihomo", type=Path, help="Enable optional exit checks with this executable")
    parser.add_argument("--probe-limit", type=int, choices=range(1, PROBE_LIMIT + 1), default=PROBE_LIMIT,
                        metavar=f"1..{PROBE_LIMIT}")
    parser.add_argument("--probe-state", type=Path, default=Path(".cache/exit-probes-cn.json"))
    parser.add_argument("--probe-interface", help="Use this Linux interface for mainland validation")
    parser.add_argument("--preview", action="store_true",
                        help="Make a local profile from a single completed two-target check")
    parser.add_argument("--prioritize", nargs="+", choices=sorted(COUNTRY_CODES), default=PRIORITY_REGIONS,
                        metavar="COUNTRY_CODE", help="Put these countries first in the optional check")
    args = parser.parse_args()
    if args.preview and (args.output_dir.resolve() == Path.cwd() or (args.output_dir / "README.md").exists()):
        parser.error("--preview requires a separate --output-dir")
    if args.probe_interface and not args.mihomo:
        parser.error("--probe-interface requires --mihomo")
    if args.mihomo:
        args.mihomo = args.mihomo.resolve()
        if not args.mihomo.is_file() or not os.access(args.mihomo, os.X_OK):
            parser.error("--mihomo must point to an executable file")
    args.prioritize = tuple(dict.fromkeys(args.prioritize))
    return args


def main():
    args = parse_args()
    start = time.monotonic()
    now = int(time.time())
    candidates = load_candidates()
    state = load_state(args.probe_state, now, COUNTRY_CODES)
    retain_verified_candidates(candidates, state, now, args.output_dir / "clash.yaml")
    report = {"mode": "preview" if args.preview else "release", "required_origin": MAINLAND}
    if args.mihomo:
        report["supplement_regions"] = supplement_sparse_regions(candidates, args.prioritize, state, now)
        report["probe"] = verify_candidates(candidates, args, state, int(time.time()))

    now = int(time.time())
    qualified = regional_nodes(candidates, state, now)
    regions = regional_nodes(candidates, state, now, preview=True) if args.preview else qualified
    report["sources"] = dict(Counter(c.source for c in candidates.values()))

    proxies = []
    country_groups = []
    breadth = Counter(c.country for c in candidates.values() if c.country)
    scoped_passes = Counter(
        result["country"] for key in candidates
        if (result := qualified_exit(state.get(key, {}), now, preview=True))
    )
    report["regions"] = {
        cc: {
            "candidates": breadth[cc], "passed_nodes": scoped_passes[cc],
            "profile_nodes": len(regions.get(cc, ())), "qualified_nodes": len(qualified.get(cc, ())),
        }
        for cc in sorted(breadth.keys() | scoped_passes.keys())
    }
    for cc, selected in regions.items():
        country_name = f"{flag_of(cc)} {CC_NAME.get(cc, cc)}"
        names = []
        for index, candidate in enumerate(selected, 1):
            name = f"{country_name} {index:02}"
            names.append(name)
            proxies.append({**candidate.proxy, "name": name})
        country_groups.append({
            "name": country_name,
            "type": "fallback",
            "url": CLIENT_DELAY_URL,
            "interval": 300,
            "timeout": CLIENT_DELAY_MS,
            "expected-status": "204",
            "lazy": True,
            "proxies": names,
        })
    country_names = [group["name"] for group in country_groups]
    groups = [
        {"name": "🚀 节点选择", "type": "select",
         "proxies": (country_names or ["REJECT"]) + ["DIRECT"]},
        *country_groups,
    ]

    clash = {
        "mixed-port": 7890,
        "allow-lan": True,
        "mode": "rule",
        "log-level": "info",
        "ipv6": True,
        "dns": {
            "enable": True,
            "listen": "0.0.0.0:1053",
            "enhanced-mode": "fake-ip",
            "nameserver": ["223.5.5.5", "119.29.29.29"],
            "fallback": ["https://dns.google/dns-query", "https://1.1.1.1/dns-query"],
            "fake-ip-filter": ["*.lan", "*.local", "localhost.*", "*.msftconnecttest.com",
                               "*.msftncsi.com", "time.*.com", "*.stun.*.*"],
        },
        "proxies": proxies,
        "proxy-groups": groups,
        "rules": [
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
            "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
            "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
            "GEOIP,CN,DIRECT",
            "MATCH,🚀 节点选择",
        ],
    }
    links = []
    for proxy in proxies:
        linker = LINKERS.get(proxy["type"])
        if linker:
            try:
                links.append(linker(proxy))
            except (KeyError, ValueError, TypeError):
                continue

    header = "# Local preview: exit passed, cross-window confirmation may still be pending.\n" if args.preview else ""
    write_output(args.output_dir / "clash.yaml",
                 header + yaml.dump(clash, Dumper=QuotedStringDumper, allow_unicode=True, sort_keys=False))
    write_output(args.output_dir / "v2ray.txt", b64e("\n".join(links)))

    last_probe = max((record["checks"][-1]["at"] for record in state.values()), default=None)
    report.update({
        "profile_nodes": len(proxies),
        "profile_regions": len(regions),
        "single_node_groups": sum(len(nodes) == 1 for nodes in regions.values()),
        "qualified_regions": len(qualified),
        "qualified_nodes": sum(map(len, qualified.values())),
        "verified_regions": len(scoped_passes),
        "last_mainland_probe": (datetime.fromtimestamp(last_probe, BJT).isoformat(timespec="seconds")
                                if last_probe is not None else None),
        "as_of": datetime.fromtimestamp(now, BJT).isoformat(timespec="seconds"),
        "elapsed_seconds": round(time.monotonic() - start, 2),
    })
    write_output(args.output_dir / "coverage.json",
                 json.dumps(report, ensure_ascii=False, indent=2) + "\n")

    readme_path = args.output_dir / "README.md"
    if readme_path.exists():
        timestamp = datetime.now(BJT).strftime("%Y-%m-%d %H:%M:%S 北京时间")
        sources = Counter(node.source for nodes in regions.values() for node in nodes)
        rows = "\n".join(f"| {tag} | {count} |" for tag, count in sources.items())
        stats = (
            f"<!--STATS-->\n更新于 **{timestamp}**，共 **{len(proxies)}** 条节点、"
            f"**{len(regions)}** 个已通过跨时段复验的国家和地区。\n\n"
            f"| 上游源 | 发布节点 |\n|---|---|\n{rows}\n<!--/STATS-->"
        )
        readme = readme_path.read_text(encoding="utf-8")
        write_output(readme_path, re.sub(r"<!--STATS-->.*?<!--/STATS-->", lambda _: stats,
                                        readme, flags=re.S))

    print(f"{'本地预览' if args.preview else '生成订阅'} {len(proxies)} 条节点、{len(regions)} 个地区，"
          f"正式合格 {len(qualified)} 个地区，用时 {report['elapsed_seconds']} 秒")
    if "probe" in report:
        print("出口复核", json.dumps(report["probe"], ensure_ascii=False))


if __name__ == "__main__":
    main()
