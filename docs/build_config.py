#!/usr/bin/env python3
"""Converts a plaintext list of vless:// / trojan:// share-links into an
Xray-core client JSON config with an auto-balancer across all servers.

Usage:
    python3 build_config.py                    # fetches SOURCE_URLS, writes both configs
    python3 build_config.py a.txt [b.txt ...]  # use local files/URLs instead, in priority order
"""
import json
import os
import re
import sys
import urllib.parse as up
import urllib.request

# Priority order: servers from earlier sources take the MAX_OUTBOUNDS slots first.
SOURCE_URLS = [
    "https://raw.githubusercontent.com/indelingDanil/MyAppVPN-subs/output/mobile.txt",
    "https://raw.githubusercontent.com/pie-with-jam/PulseProxy/main/githubmirror/30.txt",
]
# One outbound Xray can't parse makes Happ reject the whole config, so only
# transports the parser fully maps are let through.
SUPPORTED_NETS = {"tcp", "ws", "grpc", "xhttp"}
BALANCER_TAG = "balancer"
MAX_OUTBOUNDS = 30

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
OUT_LEASTLOAD = os.path.join(SCRIPT_DIR, "profile-a.json")
OUT_LEASTPING = os.path.join(SCRIPT_DIR, "profile-b.json")

FP_PRIORITY = {"chrome": 0, "edge": 1, "firefox": 2, "safari": 3, "ios": 4, "android": 5, "qq": 6, "random": 7, "": 8}


def slugify(s, maxlen=24):
    s = re.sub(r'[^a-zA-Z0-9]+', '-', s).strip('-')
    return s[:maxlen] or "srv"


def parse_vless(line):
    body = line[len("vless://"):]
    left, _, frag = body.partition('#')
    userinfo, _, hostpart = left.partition('@')
    hostport, _, query = hostpart.partition('?')
    hostport = hostport.rstrip('/')
    if ':' in hostport:
        host, port = hostport.rsplit(':', 1)
    else:
        host, port = hostport, "443"
    q = dict(up.parse_qsl(query, keep_blank_values=True))
    uuid = userinfo
    remark = up.unquote(frag) if frag else host

    net = q.get('type', 'tcp') or 'tcp'
    if net == 'raw':
        net = 'tcp'
    security = q.get('security', 'none') or 'none'
    fp = q.get('fp', '')

    outbound = {
        "protocol": "vless",
        "settings": {
            "vnext": [{
                "address": host,
                "port": int(port),
                "users": [{
                    "id": uuid,
                    "encryption": q.get('encryption', 'none') or 'none',
                    "flow": q.get('flow', '') or ''
                }]
            }]
        },
        "streamSettings": {"network": net}
    }
    if not outbound["settings"]["vnext"][0]["users"][0]["flow"]:
        del outbound["settings"]["vnext"][0]["users"][0]["flow"]

    ss = outbound["streamSettings"]

    if net == 'tcp':
        # Xray rejects the whole config ("unknown config id") on an empty header type
        header_type = q.get('headerType') or 'none'
        ss["tcpSettings"] = {"header": {"type": header_type}}
    elif net == 'xhttp':
        xhttp = {"path": q.get('path') or '/'}
        if q.get('host'):
            xhttp["host"] = q['host']
        if q.get('mode'):
            xhttp["mode"] = q['mode']
        ss["xhttpSettings"] = xhttp
    elif net == 'ws':
        path = q.get('path', '/')
        host_hdr = q.get('host', '')
        ws = {"path": path}
        if host_hdr:
            ws["headers"] = {"Host": host_hdr}
        ss["wsSettings"] = ws
    elif net == 'grpc':
        grpc = {"serviceName": q.get('serviceName', '')}
        if q.get('mode') == 'multi':
            grpc["multiMode"] = True
        authority = q.get('authority', '')
        if authority:
            grpc["authority"] = authority
        ss["grpcSettings"] = grpc

    if security == 'reality':
        ss["security"] = "reality"
        reality = {
            "serverName": q.get('sni', ''),
            "fingerprint": fp or "chrome",
            "publicKey": q.get('pbk', ''),
        }
        if q.get('sid'):
            reality["shortId"] = q.get('sid')
        if q.get('spx'):
            reality["spiderX"] = q.get('spx')
        ss["realitySettings"] = reality
    elif security == 'tls':
        ss["security"] = "tls"
        tls = {"serverName": q.get('sni', host), "fingerprint": fp or "chrome"}
        ss["tlsSettings"] = tls
    else:
        ss["security"] = "none"

    key = (uuid, host, port, net, q.get('serviceName', ''), q.get('path', ''), security, fp)
    return key, remark, outbound, FP_PRIORITY.get(fp, 9)


def parse_trojan(line):
    body = line[len("trojan://"):]
    left, _, frag = body.partition('#')
    password, _, hostpart = left.partition('@')
    hostport, _, query = hostpart.partition('?')
    hostport = hostport.rstrip('/')
    if ':' in hostport:
        host, port = hostport.rsplit(':', 1)
    else:
        host, port = hostport, "443"
    q = dict(up.parse_qsl(query, keep_blank_values=True))
    remark = up.unquote(frag) if frag else host
    net = q.get('type', 'tcp') or 'tcp'
    security = q.get('security', 'tls') or 'tls'
    fp = q.get('fp', '')

    outbound = {
        "protocol": "trojan",
        "settings": {
            "servers": [{
                "address": host,
                "port": int(port),
                "password": password
            }]
        },
        "streamSettings": {"network": net}
    }
    ss = outbound["streamSettings"]
    if net == 'ws':
        path = q.get('path', '/')
        host_hdr = q.get('host', '')
        ws = {"path": path}
        if host_hdr:
            ws["headers"] = {"Host": host_hdr}
        ss["wsSettings"] = ws
    if security == 'tls':
        ss["security"] = "tls"
        ss["tlsSettings"] = {"serverName": q.get('sni', host), "fingerprint": fp or "chrome"}
    else:
        ss["security"] = "none"

    key = (password, host, port, net, q.get('path', ''), security, fp)
    return key, remark, outbound, FP_PRIORITY.get(fp, 9)


def load_lines(source):
    if source.startswith('http://') or source.startswith('https://'):
        with urllib.request.urlopen(source, timeout=20) as resp:
            text = resp.read().decode('utf-8')
    else:
        with open(source, encoding='utf-8') as f:
            text = f.read()
    return [l.strip() for l in text.splitlines() if l.strip() and not l.startswith('#')]


def build_outbounds(lines):
    best = {}
    for line in lines:
        try:
            if line.startswith('vless://'):
                key, remark, outbound, prio = parse_vless(line)
            elif line.startswith('trojan://'):
                key, remark, outbound, prio = parse_trojan(line)
            else:
                continue
        except Exception as e:
            print("skip:", line[:60], e)
            continue
        if 'russia' in remark.lower():
            continue
        ss = outbound["streamSettings"]
        if ss["network"] not in SUPPORTED_NETS or ss["security"] == "none":
            continue
        if key not in best or prio < best[key][0]:
            best[key] = (prio, remark, outbound)

    # Round-robin across servers (key minus fp) instead of a random cut, so every
    # server keeps at least one variant and the output doesn't churn between runs.
    # Groups keep first-seen order, i.e. source priority.
    groups = {}
    for key, entry in best.items():
        groups.setdefault(key[:-1], []).append((key, entry))
    for variants in groups.values():
        variants.sort(key=lambda kv: kv[1][0])
    picked = []
    while len(picked) < MAX_OUTBOUNDS and any(groups.values()):
        for variants in groups.values():
            if variants and len(picked) < MAX_OUTBOUNDS:
                picked.append(variants.pop(0))

    outbounds = []
    for i, (key, (prio, remark, outbound)) in enumerate(sorted(picked, key=lambda kv: kv[1][1]), start=1):
        tag = f"vless-{i:02d}-{slugify(remark)}"
        outbound["tag"] = tag
        outbound["mux"] = {"enabled": False, "concurrency": 8}
        outbounds.append(outbound)
    return outbounds


def base_config(outbounds, config_name):
    return {
        "remarks": config_name,
        "ps": config_name,
        "log": {"loglevel": "warning"},
        "dns": {
            "servers": [
                "https://1.1.1.1/dns-query",
                "https://8.8.8.8/dns-query",
                "localhost"
            ]
        },
        "inbounds": [
            {
                "tag": "socks-in",
                "port": 10808,
                "listen": "127.0.0.1",
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": True},
                "sniffing": {"enabled": True, "destOverride": ["http", "tls"]}
            },
            {
                "tag": "http-in",
                "port": 10809,
                "listen": "127.0.0.1",
                "protocol": "http",
                "settings": {}
            }
        ],
        "outbounds": outbounds + [
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "block", "protocol": "blackhole", "settings": {"response": {"type": "http"}}}
        ],
        "policy": {
            "levels": {"0": {"handshake": 4, "connIdle": 300, "uplinkOnly": 1, "downlinkOnly": 1, "bufferSize": 10240}}
        }
    }


def with_least_load(config, balancer_tags):
    """Faster convergence: ranks servers into RTT tiers and only actively uses
    the best `expected` of them, instead of needing a full round on all of them
    before leastPing's flat ranking becomes meaningful."""
    config = dict(config)
    config["routing"] = {
        "domainStrategy": "AsIs",
        "balancers": [
            {
                "tag": BALANCER_TAG,
                "selector": ["vless-"],
                "strategy": {
                    "type": "leastLoad",
                    "settings": {
                        "expected": 5,
                        "baselines": ["200ms", "500ms", "1000ms", "1500ms"],
                        "tolerance": 0.3
                    }
                },
                "fallbackTag": balancer_tags[0] if balancer_tags else "direct"
            }
        ],
        "rules": [
            {"type": "field", "network": "tcp,udp", "balancerTag": BALANCER_TAG}
        ]
    }
    config["burstObservatory"] = {
        "subjectSelector": ["vless-"],
        "pingConfig": {
            "destination": "https://www.gstatic.com/generate_204",
            "interval": "20s",
            "sampling": 2,
            "timeout": "5s"
        }
    }
    return config


def with_least_ping(config, balancer_tags):
    """Known-working baseline strategy (confirmed working in Happ). Kept as an
    instant-rollback fallback if leastLoad/burstObservatory isn't supported by
    the Xray-core build bundled in the client."""
    config = dict(config)
    config["routing"] = {
        "domainStrategy": "AsIs",
        "balancers": [
            {
                "tag": BALANCER_TAG,
                "selector": ["vless-"],
                "strategy": {"type": "leastPing"},
                "fallbackTag": balancer_tags[0] if balancer_tags else "direct"
            }
        ],
        "rules": [
            {"type": "field", "network": "tcp,udp", "balancerTag": BALANCER_TAG}
        ]
    }
    config["observatory"] = {
        "subjectSelector": ["vless-"],
        "probeUrl": "https://www.gstatic.com/generate_204",
        "probeInterval": "30s",
        "enableConcurrency": True
    }
    return config


def main():
    lines = []
    for source in sys.argv[1:] or SOURCE_URLS:
        try:
            lines += load_lines(source)
        except Exception as e:
            print("source failed:", source, e)
    if not lines:
        sys.exit("no sources available, keeping previous profiles")
    outbounds = build_outbounds(lines)
    balancer_tags = [o["tag"] for o in outbounds]
    print(f"Unique servers: {len(outbounds)} (from {len(lines)} lines)")

    least_load_cfg = with_least_load(base_config(outbounds, "Profile A"), balancer_tags)
    with open(OUT_LEASTLOAD, 'w', encoding='utf-8') as f:
        json.dump(least_load_cfg, f, ensure_ascii=False, indent=2)
    print("Written (primary, leastLoad):", OUT_LEASTLOAD)

    least_ping_cfg = with_least_ping(base_config(outbounds, "Profile B (backup)"), balancer_tags)
    with open(OUT_LEASTPING, 'w', encoding='utf-8') as f:
        json.dump(least_ping_cfg, f, ensure_ascii=False, indent=2)
    print("Written (backup, leastPing):", OUT_LEASTPING)


if __name__ == '__main__':
    main()
