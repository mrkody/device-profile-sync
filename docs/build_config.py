#!/usr/bin/env python3
"""Converts a plaintext list of vless:// / trojan:// share-links into an
Xray-core client JSON config with an auto-balancer across all servers.

Usage:
    python3 build_config.py                    # fetches SOURCE_URLS, writes both configs
    python3 build_config.py a.txt [b.txt ...]  # use local files/URLs instead, slots dealt in turn
"""
import copy
import json
import os
import re
import sys
import urllib.parse as up
import urllib.request

# Priority order: servers from earlier sources take the MAX_OUTBOUNDS slots first.
# (label, url). Slots are dealt to sources in turn, so no single source can fill
# the profile: if one source's servers die, the others still carry traffic.
# The label goes into the outbound tag to see in logs which source works.
SOURCE_URLS = [
    ("ig", "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/Vless-Reality-White-Lists-Rus-Mobile.txt"),
    ("ma", "https://raw.githubusercontent.com/indelingDanil/MyAppVPN-subs/output/mobile.txt"),
    ("pp", "https://raw.githubusercontent.com/pie-with-jam/PulseProxy/main/githubmirror/30.txt"),
    ("ko", "https://raw.githubusercontent.com/kort0881/vpn-vless-configs-russia/main/data/githubmirror/ru-sni-local/vless.txt"),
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
    if q.get('path', '').startswith('%'):
        q['path'] = up.unquote(q['path'])  # some sources double-encode the path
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
    if q.get('path', '').startswith('%'):
        q['path'] = up.unquote(q['path'])  # some sources double-encode the path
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


def parse_line(line):
    if line.startswith('vless://'):
        return parse_vless(line)
    if line.startswith('trojan://'):
        return parse_trojan(line)
    return None


def build_outbounds(sources):
    """sources: list of (label, lines) in order. A server listed by several
    sources belongs to the first one."""
    best = {}  # key -> (prio, remark, outbound, label)
    for label, lines in sources:
        for line in lines:
            try:
                parsed = parse_line(line)
            except Exception as e:
                print("skip:", line[:60], e)
                continue
            if parsed is None:
                continue
            key, remark, outbound, prio = parsed
            if 'russia' in remark.lower():
                continue
            ss = outbound["streamSettings"]
            if ss["network"] not in SUPPORTED_NETS or ss["security"] == "none":
                continue
            if key not in best:
                best[key] = (prio, remark, outbound, label)
            elif prio < best[key][0]:
                best[key] = (prio, remark, outbound, best[key][3])

    # Per source: servers (key minus fp) in first-seen order, each with its fp
    # variants best-first.
    per_source = {label: {} for label, _ in sources}
    for key, entry in best.items():
        per_source[entry[3]].setdefault(key[:-1], []).append((key, entry))
    for groups in per_source.values():
        for variants in groups.values():
            variants.sort(key=lambda kv: kv[1][0])

    # Within a source: one variant of every server before a second of any, so
    # the output stays deterministic and every server gets a slot first.
    queues = []
    for groups in per_source.values():
        queue = []
        while any(groups.values()):
            for variants in groups.values():
                if variants:
                    queue.append(variants.pop(0))
        queues.append(queue)

    # Across sources: deal slots in turn.
    picked = []
    while len(picked) < MAX_OUTBOUNDS and any(queues):
        for queue in queues:
            if queue and len(picked) < MAX_OUTBOUNDS:
                picked.append(queue.pop(0))

    outbounds = []
    ordered = sorted(picked, key=lambda kv: (kv[1][3], kv[1][1]))
    for i, (key, (prio, remark, outbound, label)) in enumerate(ordered, start=1):
        outbound["tag"] = f"vless-{i:02d}-{label}-{slugify(remark)}"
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
    the Xray-core build bundled in the client.

    Also the anti-DPI experiment: every server is dialed through a freedom
    outbound that splits the TLS ClientHello, against SNI-based resets."""
    config = copy.deepcopy(config)
    for o in config["outbounds"]:
        if o["tag"].startswith("vless-"):
            o["streamSettings"].setdefault("sockopt", {})["dialerProxy"] = "fragment"
    # Tag must not start with "vless-", or the balancer selector would pick it.
    config["outbounds"].append({
        "tag": "fragment",
        "protocol": "freedom",
        "settings": {"fragment": {"packets": "tlshello", "length": "100-200", "interval": "10-20"}},
    })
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
    if len(sys.argv) > 1:
        urls = [(f"s{i}", src) for i, src in enumerate(sys.argv[1:], start=1)]
    else:
        urls = SOURCE_URLS
    sources = []
    for label, url in urls:
        try:
            sources.append((label, load_lines(url)))
        except Exception as e:
            print("source failed:", url, e)
    lines = [l for _, ls in sources for l in ls]
    if not lines:
        sys.exit("no sources available, keeping previous profiles")
    outbounds = build_outbounds(sources)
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
