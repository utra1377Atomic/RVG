"""Transferable BPB-style features for RVG — original implementation.

Features: TLS fragment + routing rules in generated client configs,
multi-format subscriptions (raw / Xray JSON / sing-box / Clash-Mihomo YAML),
private DoH proxying, chain-proxy (client-side in configs + server-side
SOCKS5/HTTP dialing), Cloudflare WARP / WARP-Pro config generation and
subscription aggregation. No code copied from BPB (GPL-3.0); ideas only.
"""
import asyncio
import base64
import json
import secrets
from urllib.parse import urlparse, parse_qs, unquote

DEFAULT_SETTINGS = {
    "fragment": {"enabled": True, "packets": "tlshello", "length": "100-200", "interval": "10-20"},
    "routing": {"bypass_ir": True, "block_quic": True, "block_ads": True, "block_malware": False},
    "doh_upstream": "https://cloudflare-dns.com/dns-query",
    "chain_proxy": "",          # vless:// trojan:// ss:// socks5:// http:// link
    "chain_server_side": False,  # dial out through chain (socks5/http only)
    "aggregate_urls": [],        # external subscription URLs merged into subs
    "warp": None,                # generated warp account/config cache
}

SETTINGS = json.loads(json.dumps(DEFAULT_SETTINGS))


def merge_settings(saved):
    if isinstance(saved, dict):
        for k, v in saved.items():
            if k in DEFAULT_SETTINGS:
                if isinstance(v, dict) and isinstance(DEFAULT_SETTINGS[k], dict):
                    SETTINGS[k].update(v)
                else:
                    SETTINGS[k] = v
    return SETTINGS


# ── share-link parsing ────────────────────────────────────────────────────────
def parse_link(link: str):
    link = link.strip()
    if not link or "://" not in link:
        return None
    scheme = link.split("://", 1)[0].lower()
    if scheme in ("vless", "trojan"):
        u = urlparse(link)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        return {"type": scheme, "name": unquote(u.fragment) or scheme,
                "server": u.hostname, "port": u.port or 443,
                "uuid": unquote(u.username or ""), "password": unquote(u.username or ""),
                "params": q, "raw": link}
    if scheme == "ss":
        u = urlparse(link)
        userinfo = unquote(u.username or "")
        try:
            pad = "=" * (-len(userinfo) % 4)
            decoded = base64.urlsafe_b64decode(userinfo + pad).decode()
            cipher, password = decoded.split(":", 1)
        except Exception:
            cipher, password = "chacha20-ietf-poly1305", userinfo
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        return {"type": "shadowsocks", "name": unquote(u.fragment) or "ss",
                "server": u.hostname, "port": u.port or 443,
                "cipher": cipher, "password": password, "params": q, "raw": link}
    if scheme in ("socks", "socks5", "http", "https"):
        u = urlparse(link)
        return {"type": "socks" if scheme.startswith("socks") else "http",
                "name": unquote(u.fragment) or scheme, "server": u.hostname,
                "port": u.port or (1080 if scheme.startswith("socks") else 8080),
                "username": unquote(u.username or ""), "password": unquote(u.password or ""),
                "params": {}, "raw": link}
    return None


def parse_links(lines):
    out, seen = [], set()
    for ln in lines:
        p = parse_link(ln)
        if p and p["server"] and ln.strip() not in seen:
            seen.add(ln.strip())
            out.append(p)
    return out


# ── Xray config ───────────────────────────────────────────────────────────────
def _xray_stream(p):
    q = p["params"]
    net = q.get("type", "ws")
    stream = {"network": net, "security": q.get("security", "tls"),
              "tlsSettings": {"serverName": q.get("sni") or p["server"],
                              "fingerprint": q.get("fp", "chrome"),
                              "alpn": (q.get("alpn") or "h2,http/1.1").split(",")}}
    if net == "ws":
        stream["wsSettings"] = {"path": q.get("path", "/"),
                                "headers": {"Host": q.get("host") or p["server"]}}
    elif net == "xhttp":
        stream["xhttpSettings"] = {"path": q.get("path", "/"),
                                   "host": q.get("host") or p["server"],
                                   "mode": q.get("mode", "auto")}
    return stream


def _xray_outbound(p, tag):
    if p["type"] == "vless":
        return {"tag": tag, "protocol": "vless",
                "settings": {"vnext": [{"address": p["server"], "port": p["port"],
                                        "users": [{"id": p["uuid"], "encryption": "none"}]}]},
                "streamSettings": _xray_stream(p)}
    if p["type"] == "trojan":
        return {"tag": tag, "protocol": "trojan",
                "settings": {"servers": [{"address": p["server"], "port": p["port"],
                                          "password": p["password"]}]},
                "streamSettings": _xray_stream(p)}
    if p["type"] == "shadowsocks":
        ob = {"tag": tag, "protocol": "shadowsocks",
              "settings": {"servers": [{"address": p["server"], "port": p["port"],
                                        "method": p["cipher"], "password": p["password"]}]}}
        plugin = p["params"].get("plugin", "")
        if "v2ray-plugin" in plugin:
            opts = dict(kv.split("=", 1) if "=" in kv else (kv, "")
                        for kv in plugin.split(";")[1:])
            ob["streamSettings"] = {
                "network": "ws", "security": "tls" if "tls" in plugin else "none",
                "tlsSettings": {"serverName": opts.get("host") or p["server"]},
                "wsSettings": {"path": opts.get("path", "/ss-ws"),
                               "headers": {"Host": opts.get("host") or p["server"]}}}
        return ob
    if p["type"] in ("socks", "http"):
        srv = {"address": p["server"], "port": p["port"]}
        if p.get("username"):
            srv["users"] = [{"user": p["username"], "pass": p["password"]}]
        return {"tag": tag, "protocol": p["type"], "settings": {"servers": [srv]}}
    return None


def xray_config(links, host, settings=SETTINGS):
    nodes = parse_links(links)
    frag = settings["fragment"]
    outbounds = []
    if frag.get("enabled"):
        outbounds.append({"tag": "fragment", "protocol": "freedom",
                          "settings": {"fragment": {"packets": frag["packets"],
                                                    "length": frag["length"],
                                                    "interval": frag["interval"]}},
                          "streamSettings": {"sockopt": {"tcpNoDelay": True}}})
    chain = parse_link(settings.get("chain_proxy") or "")
    if chain:
        cob = _xray_outbound(chain, "chain")
        if cob:
            outbounds.append(cob)
    tags = []
    for i, p in enumerate(nodes):
        tag = f"proxy-{i+1}"
        ob = _xray_outbound(p, tag)
        if not ob:
            continue
        sockopt = {}
        if frag.get("enabled"):
            sockopt["dialerProxy"] = "fragment"
        if chain:
            ob.setdefault("proxySettings", {"tag": "chain"})
        if sockopt:
            ob.setdefault("streamSettings", {})["sockopt"] = sockopt
        outbounds.append(ob)
        tags.append(tag)
    warp = settings.get("warp")
    if warp:
        outbounds.append(_xray_warp_outbound(warp, "warp"))
        tags.append("warp")
    outbounds += [{"tag": "direct", "protocol": "freedom"},
                  {"tag": "block", "protocol": "blackhole"}]
    r = settings["routing"]
    rules = [{"type": "field", "domain": ["geosite:private"], "outboundTag": "direct"},
             {"type": "field", "ip": ["geoip:private"], "outboundTag": "direct"}]
    if r.get("block_ads"):
        rules.append({"type": "field", "domain": ["geosite:category-ads-all"], "outboundTag": "block"})
    if r.get("block_malware"):
        rules.append({"type": "field", "domain": ["geosite:malware", "geosite:phishing"], "outboundTag": "block"})
    if r.get("block_quic"):
        rules.append({"type": "field", "network": "udp", "port": "443", "outboundTag": "block"})
    if r.get("bypass_ir"):
        rules.append({"type": "field", "domain": ["geosite:category-ir", "domain:.ir"], "outboundTag": "direct"})
        rules.append({"type": "field", "ip": ["geoip:ir"], "outboundTag": "direct"})
    return {"log": {"loglevel": "warning"},
            "dns": {"servers": [f"https://{host}/dns-query", "1.1.1.1"]},
            "inbounds": [{"tag": "socks-in", "port": 10808, "protocol": "socks",
                          "settings": {"udp": True}},
                         {"tag": "http-in", "port": 10809, "protocol": "http"}],
            "outbounds": outbounds,
            "routing": {"domainStrategy": "IPIfNonMatch", "rules": rules},
            "remarks": "RVG (fragment+routing)"}


# ── sing-box config ───────────────────────────────────────────────────────────
def _singbox_outbound(p, tag, settings):
    q = p["params"]
    base = {"tag": tag, "server": p["server"], "server_port": p["port"]}
    if p["type"] in ("vless", "trojan"):
        base["type"] = p["type"]
        if p["type"] == "vless":
            base["uuid"] = p["uuid"]
        else:
            base["password"] = p["password"]
        base["tls"] = {"enabled": True, "server_name": q.get("sni") or p["server"],
                       "utls": {"enabled": True, "fingerprint": q.get("fp", "chrome")},
                       "alpn": (q.get("alpn") or "h2,http/1.1").split(",")}
        net = q.get("type", "ws")
        if net == "ws":
            base["transport"] = {"type": "ws", "path": q.get("path", "/"),
                                 "headers": {"Host": q.get("host") or p["server"]}}
        elif net == "xhttp":
            base["transport"] = {"type": "http", "path": q.get("path", "/"),
                                 "host": [q.get("host") or p["server"]]}
    elif p["type"] == "shadowsocks":
        base.update({"type": "shadowsocks", "method": p["cipher"], "password": p["password"]})
        plugin = p["params"].get("plugin", "")
        if "v2ray-plugin" in plugin:
            base["plugin"] = "v2ray-plugin"
            base["plugin_opts"] = plugin.split(";", 1)[1] if ";" in plugin else "tls"
    elif p["type"] in ("socks", "http"):
        base["type"] = p["type"]
        if p.get("username"):
            base["username"], base["password"] = p["username"], p["password"]
    else:
        return None
    if settings["fragment"].get("enabled") and p["type"] in ("vless", "trojan"):
        base["tls"]["fragment"] = True
        base["tls"]["fragment_fallback_delay"] = "500ms"
    return base


def singbox_config(links, host, settings=SETTINGS):
    nodes = parse_links(links)
    outbounds, tags = [], []
    chain = parse_link(settings.get("chain_proxy") or "")
    if chain:
        cob = _singbox_outbound(chain, "chain", settings)
        if cob:
            outbounds.append(cob)
    for i, p in enumerate(nodes):
        tag = p["name"][:40] or f"proxy-{i+1}"
        if tag in tags:
            tag = f"{tag}-{i+1}"
        ob = _singbox_outbound(p, tag, settings)
        if not ob:
            continue
        if chain:
            ob["detour"] = "chain"
        outbounds.append(ob)
        tags.append(tag)
    warp = settings.get("warp")
    if warp:
        outbounds.append(_singbox_warp_outbound(warp, "warp"))
        tags.append("warp")
    r = settings["routing"]
    rules = [{"ip_is_private": True, "outbound": "direct"}]
    if r.get("block_quic"):
        rules.append({"network": "udp", "port": 443, "outbound": "block"})
    if r.get("bypass_ir"):
        rules.append({"domain_suffix": [".ir"], "outbound": "direct"})
        rules.append({"rule_set": "geoip-ir", "outbound": "direct"})
    if r.get("block_ads"):
        rules.append({"rule_set": "geosite-ads", "outbound": "block"})
    rule_sets = []
    if r.get("bypass_ir"):
        rule_sets.append({"tag": "geoip-ir", "type": "remote", "format": "binary",
                          "url": "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ir.srs",
                          "download_detour": "direct"})
    if r.get("block_ads"):
        rule_sets.append({"tag": "geosite-ads", "type": "remote", "format": "binary",
                          "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs",
                          "download_detour": "direct"})
    return {"log": {"level": "warn"},
            "dns": {"servers": [{"tag": "doh", "type": "https", "server": host,
                                 "path": "/dns-query", "detour": "proxy"}],
                    "final": "doh"},
            "inbounds": [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1",
                          "listen_port": 2080}],
            "outbounds": [{"type": "selector", "tag": "proxy", "outbounds": tags or ["direct"],
                           "default": tags[0] if tags else "direct"},
                          {"type": "urltest", "tag": "auto", "outbounds": tags or ["direct"]},
                          *outbounds,
                          {"type": "direct", "tag": "direct"},
                          {"type": "block", "tag": "block"}],
            "route": {"rules": rules, "rule_set": rule_sets, "final": "proxy",
                      "auto_detect_interface": True}}


# ── Clash / Mihomo YAML ───────────────────────────────────────────────────────
def _yaml_str(s):
    return json.dumps(str(s), ensure_ascii=False)


def clash_config(links, host, settings=SETTINGS):
    nodes = parse_links(links)
    lines = ["mixed-port: 7890", "allow-lan: false", "mode: rule", "log-level: warning",
             "ipv6: true", "dns:", "  enable: true", "  enhanced-mode: fake-ip",
             "  nameserver:", f"    - https://{host}/dns-query", "    - 1.1.1.1",
             "proxies:"]
    names = []
    chain = parse_link(settings.get("chain_proxy") or "")
    chain_name = None
    all_nodes = ([chain] if chain else []) + nodes
    for i, p in enumerate(all_nodes):
        name = ("chain" if chain and i == 0 else (p["name"][:40] or f"proxy-{i}"))
        if name in names:
            name = f"{name}-{i}"
        names.append(name)
        if chain and i == 0:
            chain_name = name
        q = p["params"]
        lines.append(f"  - name: {_yaml_str(name)}")
        if p["type"] == "vless":
            lines += ["    type: vless", f"    server: {_yaml_str(p['server'])}",
                      f"    port: {p['port']}", f"    uuid: {_yaml_str(p['uuid'])}",
                      "    udp: true", "    tls: true",
                      f"    servername: {_yaml_str(q.get('sni') or p['server'])}",
                      f"    client-fingerprint: {_yaml_str(q.get('fp', 'chrome'))}",
                      f"    network: {_yaml_str(q.get('type', 'ws'))}"]
            if q.get("type", "ws") == "ws":
                lines += ["    ws-opts:", f"      path: {_yaml_str(q.get('path', '/'))}",
                          "      headers:", f"        Host: {_yaml_str(q.get('host') or p['server'])}"]
            elif q.get("type") == "xhttp":
                lines += ["    xhttp-opts:", f"      path: {_yaml_str(q.get('path', '/'))}",
                          f"      host: {_yaml_str(q.get('host') or p['server'])}",
                          f"      mode: {_yaml_str(q.get('mode', 'auto'))}"]
        elif p["type"] == "trojan":
            lines += ["    type: trojan", f"    server: {_yaml_str(p['server'])}",
                      f"    port: {p['port']}", f"    password: {_yaml_str(p['password'])}",
                      "    udp: true",
                      f"    sni: {_yaml_str(q.get('sni') or p['server'])}",
                      f"    client-fingerprint: {_yaml_str(q.get('fp', 'chrome'))}",
                      f"    network: {_yaml_str(q.get('type', 'ws'))}"]
            if q.get("type", "ws") == "ws":
                lines += ["    ws-opts:", f"      path: {_yaml_str(q.get('path', '/'))}",
                          "      headers:", f"        Host: {_yaml_str(q.get('host') or p['server'])}"]
            elif q.get("type") == "xhttp":
                lines += ["    xhttp-opts:", f"      path: {_yaml_str(q.get('path', '/'))}",
                          f"      host: {_yaml_str(q.get('host') or p['server'])}",
                          f"      mode: {_yaml_str(q.get('mode', 'auto'))}"]
        elif p["type"] == "shadowsocks":
            lines += ["    type: ss", f"    server: {_yaml_str(p['server'])}",
                      f"    port: {p['port']}", f"    cipher: {_yaml_str(p['cipher'])}",
                      f"    password: {_yaml_str(p['password'])}", "    udp: true"]
            plugin = q.get("plugin", "")
            if "v2ray-plugin" in plugin:
                opts = dict(kv.split("=", 1) if "=" in kv else (kv, "")
                            for kv in plugin.split(";")[1:])
                lines += ["    plugin: v2ray-plugin", "    plugin-opts:",
                          "      mode: websocket",
                          f"      host: {_yaml_str(opts.get('host') or p['server'])}",
                          f"      path: {_yaml_str(opts.get('path', '/ss-ws'))}",
                          f"      tls: {'true' if 'tls' in plugin else 'false'}",
                          "      mux: false"]
        elif p["type"] in ("socks", "http"):
            lines += [f"    type: {p['type'] if p['type'] == 'http' else 'socks5'}",
                      f"    server: {_yaml_str(p['server'])}", f"    port: {p['port']}"]
            if p.get("username"):
                lines += [f"    username: {_yaml_str(p['username'])}",
                          f"    password: {_yaml_str(p['password'])}"]
        if chain_name and name != chain_name:
            lines.append(f"    dialer-proxy: {_yaml_str(chain_name)}")
    warp = settings.get("warp")
    if warp:
        names.append("warp")
        lines += _clash_warp_lines(warp)
    proxy_names = [n for n in names if n != chain_name]
    lines += ["proxy-groups:", "  - name: PROXY", "    type: select",
              "    proxies:"] + [f"      - {_yaml_str(n)}" for n in proxy_names + ["DIRECT"]]
    lines += ["  - name: AUTO", "    type: url-test",
              "    url: https://www.gstatic.com/generate_204", "    interval: 300",
              "    proxies:"] + [f"      - {_yaml_str(n)}" for n in proxy_names]
    r = settings["routing"]
    lines.append("rules:")
    if r.get("block_quic"):
        lines.append("  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT")
    if r.get("block_ads"):
        lines.append("  - GEOSITE,category-ads-all,REJECT")
    if r.get("block_malware"):
        lines += ["  - GEOSITE,malware,REJECT", "  - GEOSITE,phishing,REJECT"]
    if r.get("bypass_ir"):
        lines += ["  - GEOSITE,category-ir,DIRECT", "  - DOMAIN-SUFFIX,ir,DIRECT",
                  "  - GEOIP,IR,DIRECT"]
    lines += ["  - GEOIP,private,DIRECT", "  - MATCH,PROXY"]
    return "\n".join(lines) + "\n"


# ── WARP generation ───────────────────────────────────────────────────────────
def _wg_keypair():
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    priv = X25519PrivateKey.generate()
    priv_b = priv.private_bytes(serialization.Encoding.Raw,
                                serialization.PrivateFormat.Raw,
                                serialization.NoEncryption())
    pub_b = priv.public_key().public_bytes(serialization.Encoding.Raw,
                                            serialization.PublicFormat.Raw)
    return (base64.b64encode(priv_b).decode(), base64.b64encode(pub_b).decode())


async def generate_warp(http_client, pro=False):
    """Register a free Cloudflare WARP device and return WG parameters."""
    priv, pub = _wg_keypair()
    body = {"key": pub, "install_id": "", "fcm_token": "",
            "tos": "2024-01-01T00:00:00.000+00:00", "model": "PC",
            "serial_number": secrets.token_hex(8), "locale": "en_US"}
    r = await http_client.post(
        "https://api.cloudflareclient.com/v0a4005/reg", json=body,
        headers={"User-Agent": "okhttp/3.12.1", "CF-Client-Version": "a-6.10-2158"},
        timeout=20)
    r.raise_for_status()
    d = r.json()
    cfg = d.get("config") or {}
    peers = cfg.get("peers") or [{}]
    peer = peers[0]
    endpoint = ((peer.get("endpoint") or {}).get("host") or "engage.cloudflareclient.com:2408")
    if ":" not in endpoint:
        endpoint += ":2408"
    iface = cfg.get("interface") or {}
    addrs = iface.get("addresses") or {}
    warp = {"private_key": priv,
            "peer_public_key": peer.get("public_key", ""),
            "endpoint": endpoint,
            "address_v4": addrs.get("v4", "172.16.0.2") + "/32",
            "address_v6": (addrs.get("v6", "") + "/128") if addrs.get("v6") else "",
            "reserved": list((cfg.get("client_id") and
                              base64.b64decode(cfg["client_id"])) or b"\x00\x00\x00")[:3],
            "pro": bool(pro)}
    return warp


def warp_wg_config(warp, pro=False):
    lines = ["[Interface]", f"PrivateKey = {warp['private_key']}",
             f"Address = {warp['address_v4']}" +
             (f", {warp['address_v6']}" if warp.get("address_v6") else ""),
             "DNS = 1.1.1.1, 1.0.0.1", "MTU = 1280"]
    if pro:  # Amnezia-style junk packets (WARP-Pro anti-DPI)
        lines += ["Jc = 4", "Jmin = 40", "Jmax = 70", "S1 = 0", "S2 = 0",
                  "H1 = 1", "H2 = 2", "H3 = 3", "H4 = 4"]
    host, _, port = warp["endpoint"].rpartition(":")
    lines += ["", "[Peer]", f"PublicKey = {warp['peer_public_key']}",
              "AllowedIPs = 0.0.0.0/0, ::/0",
              f"Endpoint = {host}:{port}", "PersistentKeepalive = 25"]
    return "\n".join(lines) + "\n"


def _xray_warp_outbound(warp, tag):
    host, _, port = warp["endpoint"].rpartition(":")
    return {"tag": tag, "protocol": "wireguard",
            "settings": {"secretKey": warp["private_key"],
                         "address": [warp["address_v4"]] +
                                    ([warp["address_v6"]] if warp.get("address_v6") else []),
                         "peers": [{"publicKey": warp["peer_public_key"],
                                    "endpoint": f"{host}:{port}",
                                    "keepAlive": 25}],
                         "reserved": warp.get("reserved", [0, 0, 0]), "mtu": 1280}}


def _singbox_warp_outbound(warp, tag):
    host, _, port = warp["endpoint"].rpartition(":")
    return {"type": "wireguard", "tag": tag, "server": host,
            "server_port": int(port or 2408),
            "local_address": [warp["address_v4"]] +
                             ([warp["address_v6"]] if warp.get("address_v6") else []),
            "private_key": warp["private_key"],
            "peer_public_key": warp["peer_public_key"],
            "reserved": warp.get("reserved", [0, 0, 0]), "mtu": 1280}


def _clash_warp_lines(warp):
    host, _, port = warp["endpoint"].rpartition(":")
    return ["  - name: warp", "    type: wireguard",
            f"    server: {_yaml_str(host)}", f"    port: {int(port or 2408)}",
            f"    private-key: {_yaml_str(warp['private_key'])}",
            f"    public-key: {_yaml_str(warp['peer_public_key'])}",
            f"    ip: {_yaml_str(warp['address_v4'].split('/')[0])}",
            "    udp: true", "    mtu: 1280",
            f"    reserved: {warp.get('reserved', [0, 0, 0])}"]


# ── aggregation ───────────────────────────────────────────────────────────────
async def fetch_aggregated(http_client, urls):
    lines = []
    for url in urls or []:
        try:
            r = await http_client.get(url, timeout=15)
            if r.status_code != 200:
                continue
            text = r.text.strip()
            if "://" not in text:
                try:
                    text = base64.b64decode(text + "=" * (-len(text) % 4)).decode(errors="ignore")
                except Exception:
                    continue
            lines += [ln.strip() for ln in text.splitlines()
                      if "://" in ln and parse_link(ln.strip())]
        except Exception:
            continue
    return list(dict.fromkeys(lines))


# ── server-side chain dialing (SOCKS5 / HTTP CONNECT) ────────────────────────
async def dial(address, port, timeout=10.0):
    """open_connection replacement; routes via chain proxy when enabled."""
    chain_raw = SETTINGS.get("chain_proxy") or ""
    if not (SETTINGS.get("chain_server_side") and chain_raw):
        return await asyncio.wait_for(asyncio.open_connection(address, port), timeout)
    chain = parse_link(chain_raw)
    if not chain or chain["type"] not in ("socks", "http"):
        return await asyncio.wait_for(asyncio.open_connection(address, port), timeout)
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(chain["server"], chain["port"]), timeout)
    try:
        if chain["type"] == "http":
            req = f"CONNECT {address}:{port} HTTP/1.1\r\nHost: {address}:{port}\r\n"
            if chain.get("username"):
                cred = base64.b64encode(
                    f"{chain['username']}:{chain['password']}".encode()).decode()
                req += f"Proxy-Authorization: Basic {cred}\r\n"
            writer.write((req + "\r\n").encode())
            await writer.drain()
            status = await asyncio.wait_for(reader.readline(), timeout)
            if b" 200" not in status:
                raise ConnectionError(f"chain http proxy: {status!r}")
            while True:
                line = await asyncio.wait_for(reader.readline(), timeout)
                if line in (b"\r\n", b"\n", b""):
                    break
        else:
            auth = bool(chain.get("username"))
            writer.write(bytes([5, 2 if auth else 1, 0] + ([2] if auth else [])))
            await writer.drain()
            ver, method = await asyncio.wait_for(reader.readexactly(2), timeout)
            if method == 2:
                u = chain["username"].encode(); p = chain["password"].encode()
                writer.write(bytes([1, len(u)]) + u + bytes([len(p)]) + p)
                await writer.drain()
                await asyncio.wait_for(reader.readexactly(2), timeout)
            try:
                import ipaddress
                ip = ipaddress.ip_address(address)
                atyp = 1 if ip.version == 4 else 4
                addr_b = ip.packed
            except ValueError:
                atyp = 3
                enc = address.encode()
                addr_b = bytes([len(enc)]) + enc
            writer.write(bytes([5, 1, 0, atyp]) + addr_b + int(port).to_bytes(2, "big"))
            await writer.drain()
            head = await asyncio.wait_for(reader.readexactly(4), timeout)
            if head[1] != 0:
                raise ConnectionError(f"chain socks5 reply {head[1]}")
            if head[3] == 1:
                await reader.readexactly(4 + 2)
            elif head[3] == 3:
                ln = (await reader.readexactly(1))[0]
                await reader.readexactly(ln + 2)
            elif head[3] == 4:
                await reader.readexactly(16 + 2)
        return reader, writer
    except Exception:
        writer.close()
        raise


# ── format dispatcher ─────────────────────────────────────────────────────────
def render_subscription(lines, host, fmt, settings=SETTINGS):
    fmt = (fmt or "raw").lower()
    if fmt in ("xray", "v2ray", "json-xray"):
        return json.dumps(xray_config(lines, host, settings), ensure_ascii=False), "application/json"
    if fmt in ("singbox", "sing-box", "sb"):
        return json.dumps(singbox_config(lines, host, settings), ensure_ascii=False), "application/json"
    if fmt in ("clash", "mihomo", "yaml"):
        return clash_config(lines, host, settings), "text/yaml; charset=utf-8"
    content = base64.b64encode("\n".join(lines).encode()).decode()
    return content, "text/plain"
