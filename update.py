import base64
import concurrent.futures
import json
import os
import pathlib
import re
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
import yaml

YAML_FEEDS = [
    "https://raw.githubusercontent.com/shaoyouvip/free/main/mihomo.yaml",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/clash.yaml",
    "https://raw.githubusercontent.com/anaer/Sub/main/clash.yaml",
    "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list.yml",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/Eternity.yml",
]
URI_FEEDS = [
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/vmess.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/trojan.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/all_sub.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/all_configs.txt",
    "https://raw.githubusercontent.com/mheidari98/.proxy/main/all",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/vmess.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/trojan.txt",
    "https://raw.githubusercontent.com/NiREvil/vless/main/sub/SSTime",
    "https://raw.githubusercontent.com/roosterkid/openproxylist/main/V2RAY_RAW.txt",
]

BAD_HOST_RE = re.compile(
    r"(vmess|vless|trojan|v2ray|xray|shadowsocks|clash|proxy|vpn|"
    r"ir-learn\.com|cleanfoodshop\.org|dobrotogether\.fun|wbciran\.com|glnyhlgc\.com|"
    r"\.(dpdns\.org|workers\.dev|pages\.dev|duckdns\.org|ddns\.net|no-ip\.|eu\.org|"
    r"eu\.cc|qzz\.io|us\.kg|cc\.cd|cloudns\.[a-z]+|ggff\.net|de5\.net|"
    r"tk|ml|ga|cf|gq|xyz|top|cfd|sbs|icu|buzz)$)",
    re.IGNORECASE,
)
CHROME_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
OUT_FILE = pathlib.Path("ucretsiz-ws443.yaml")
MIHOMO_BIN = pathlib.Path(os.environ.get("MIHOMO_BIN", "./mihomo")).resolve()


def _clean_path(path):
    p = urllib.parse.unquote(str(path or "/")).strip()
    return p if p.startswith("/") else "/" + p


def normalize_node(p):
    if not isinstance(p, dict):
        return None
    ptype = str(p.get("type", "")).lower()
    if ptype not in ("vless", "vmess", "trojan"):
        return None
    try:
        if int(p.get("port", 0)) != 443:
            return None
    except (TypeError, ValueError):
        return None
    net = str(p.get("network", "")).lower()
    if net not in ("ws", "xhttp"):
        return None
    if p.get("reality-opts"):
        return None
    if ptype in ("vless", "vmess") and not p.get("tls"):
        return None
    if ptype == "vless" and str(p.get("encryption") or "none").lower() not in ("", "none"):
        return None
    server = str(p.get("server", "")).strip()
    cred = str(p.get("uuid") or p.get("password") or "").strip()
    if not server or not cred or ":" in server:
        return None

    opts = dict(p.get("ws-opts") or p.get("xhttp-opts") or {})
    path = _clean_path(opts.get("path"))
    headers = dict(opts.get("headers") or {})
    sni = str(p.get("servername") or p.get("sni") or opts.get("host") or headers.get("Host") or headers.get("host") or server).strip()
    host = str(opts.get("host") or headers.get("Host") or headers.get("host") or sni).strip()
    if BAD_HOST_RE.search(host) or BAD_HOST_RE.search(sni):
        return None

    node = {
        "name": "tmp",
        "type": ptype,
        "server": server,
        "port": 443,
        "tls": True,
        "skip-cert-verify": True,
        "udp": True,
        "network": net,
        "client-fingerprint": "chrome",
    }
    if net == "ws":
        node["ws-opts"] = {"path": path, "headers": {"Host": host, "User-Agent": CHROME_UA}}
    else:
        node["alpn"] = ["h2", "http/1.1"]
        node["xhttp-opts"] = {"path": path, "host": host, "mode": str(opts.get("mode") or "auto")}
    if ptype == "vless":
        node["uuid"] = cred
        node["servername"] = sni
    elif ptype == "vmess":
        node["uuid"] = cred
        node["alterId"] = int(p.get("alterId") or 0)
        node["cipher"] = str(p.get("cipher") or "auto")
        node["servername"] = sni
    else:
        node["password"] = cred
        node["sni"] = sni
    return node


def parse_uri(line):
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    try:
        if line.startswith("vmess://"):
            b64 = line[8:].split("#", 1)[0].strip()
            b64 += "=" * (-len(b64) % 4)
            j = json.loads(base64.b64decode(b64).decode("utf-8", "ignore"))
            if str(j.get("port")) != "443" or str(j.get("net", "")).lower() != "ws":
                return None
            if str(j.get("tls", "")).lower() not in ("tls", "1", "true"):
                return None
            return normalize_node({
                "type": "vmess",
                "server": j.get("add"),
                "port": 443,
                "uuid": j.get("id"),
                "alterId": j.get("aid", 0),
                "cipher": j.get("scy") or "auto",
                "tls": True,
                "servername": j.get("sni") or j.get("host") or j.get("add"),
                "network": "ws",
                "ws-opts": {"path": j.get("path") or "/", "headers": {"Host": j.get("host") or j.get("sni") or j.get("add")}},
            })
        if line.startswith(("vless://", "trojan://")):
            u = urllib.parse.urlsplit(line)
            if u.port != 443 or not u.hostname or not u.username:
                return None
            q = {k.lower(): v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
            qtype = q.get("type", "").lower()
            if qtype == "splithttp":
                qtype = "xhttp"
            if qtype not in ("ws", "xhttp"):
                return None
            sec = q.get("security", "").lower()
            if sec == "reality" or (u.scheme == "vless" and sec != "tls"):
                return None
            if u.scheme == "vless" and q.get("encryption", "none").lower() not in ("", "none"):
                return None
            sni = q.get("sni") or q.get("host") or u.hostname
            host = q.get("host") or sni
            opts_key = "ws-opts" if qtype == "ws" else "xhttp-opts"
            opts_val = {"path": q.get("path") or "/", "headers": {"Host": host}} if qtype == "ws" else {"path": q.get("path") or "/", "host": host, "mode": q.get("mode") or "auto"}
            return normalize_node({
                "type": u.scheme,
                "server": u.hostname,
                "port": 443,
                "uuid": urllib.parse.unquote(u.username) if u.scheme == "vless" else None,
                "password": urllib.parse.unquote(u.username) if u.scheme == "trojan" else None,
                "tls": True,
                "servername": sni,
                "sni": sni,
                "network": qtype,
                opts_key: opts_val,
            })
    except Exception:
        return None
    return None


def probe_ws101(node):
    server = node["server"]
    path = node["ws-opts"]["path"]
    host = node["ws-opts"]["headers"]["Host"]
    sni = node.get("servername") or node.get("sni") or host

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    req = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"Upgrade: websocket\r\n"
        f"Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        f"Sec-WebSocket-Version: 13\r\n"
        f"User-Agent: {CHROME_UA}\r\n\r\n"
    ).encode("ascii", "ignore")

    t0 = time.perf_counter()
    try:
        with socket.create_connection((server, 443), timeout=2.0) as raw:
            raw.settimeout(2.0)
            with ctx.wrap_socket(raw, server_hostname=sni) as tls:
                tls.sendall(req)
                resp = tls.recv(256).decode("latin1", "ignore")
                first = resp.splitlines()[0] if resp else ""
                if " 101 " in first or first.startswith("HTTP/1.1 101"):
                    return (time.perf_counter() - t0, node)
    except Exception:
        return None
    return None


def verify_with_mihomo(nodes):
    if not nodes or not MIHOMO_BIN.exists():
        raise RuntimeError(f"Mihomo binary not found at {MIHOMO_BIN}")

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        ctrl_port = s.getsockname()[1]

    named, by_name = [], {}
    for i, (_, n) in enumerate(nodes, 1):
        c = dict(n)
        c["name"] = f"cand-{i:03d}"
        named.append(c)
        by_name[c["name"]] = c

    cfg = {
        "mixed-port": 0,
        "ipv6": False,
        "log-level": "silent",
        "external-controller": f"127.0.0.1:{ctrl_port}",
        "proxies": named,
        "proxy-groups": [{"name": "TEST", "type": "select", "proxies": [c["name"] for c in named]}],
        "rules": ["MATCH,DIRECT"],
    }

    with tempfile.TemporaryDirectory(prefix="mihomo-test-") as tmp:
        cfg_path = pathlib.Path(tmp) / "test.yaml"
        cfg_path.write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")
        proc = subprocess.Popen(
            [str(MIHOMO_BIN), "-d", tmp, "-f", str(cfg_path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            for _ in range(30):
                try:
                    urllib.request.urlopen(f"http://127.0.0.1:{ctrl_port}/version", timeout=0.5).read()
                    break
                except Exception:
                    time.sleep(0.2)
            url = (
                f"http://127.0.0.1:{ctrl_port}/group/TEST/delay"
                f"?url=https://www.gstatic.com/generate_204&timeout=4000"
            )
            delays = json.loads(urllib.request.urlopen(url, timeout=20).read().decode("utf-8", "replace"))
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except Exception:
                proc.kill()

    verified = [(ms, by_name[name]) for name, ms in (delays or {}).items() if isinstance(ms, int) and 0 < ms < 3500 and name in by_name]
    verified.sort(key=lambda x: x[0])
    return verified


def main():
    candidates, seen, host_count = [], set(), {}

    def _host_of(node):
        if node["network"] == "ws":
            return node["ws-opts"]["headers"]["Host"].lower()
        return node["xhttp-opts"]["host"].lower()

    def _path_of(node):
        return node["ws-opts"]["path"] if node["network"] == "ws" else node["xhttp-opts"]["path"]

    def _root_domain(host):
        parts = host.lower().strip(".").split(".")
        return ".".join(parts[-2:]) if len(parts) >= 2 else host.lower()

    def add(node):
        if not node:
            return
        hk = _host_of(node)
        rk = _root_domain(hk)
        if host_count.get(hk, 0) >= 2 or host_count.get("root:" + rk, 0) >= 6:
            return
        cred = node.get("uuid") or node.get("password") or ""
        key = (node["type"], node["network"], node["server"], cred, _path_of(node))
        if key not in seen:
            seen.add(key)
            host_count[hk] = host_count.get(hk, 0) + 1
            host_count["root:" + rk] = host_count.get("root:" + rk, 0) + 1
            candidates.append(node)

    def fetch(url):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": CHROME_UA})
            return url, urllib.request.urlopen(req, timeout=15).read().decode("utf-8", "replace")
        except Exception as e:
            print(f"Warn {url}: {e}")
            return url, ""

    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        fetched = dict(ex.map(fetch, YAML_FEEDS + URI_FEEDS))

    for url in YAML_FEEDS:
        raw = fetched.get(url, "")
        if not raw:
            continue
        try:
            data = yaml.safe_load(raw) or {}
            for p in data.get("proxies") or []:
                add(normalize_node(p))
        except Exception as e:
            print(f"Warn parse {url}: {e}")

    for url in URI_FEEDS:
        raw = fetched.get(url, "").strip()
        if not raw:
            continue
        if "://" not in raw[:500]:
            try:
                raw = base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8", "ignore")
            except Exception:
                pass
        for line in raw.splitlines():
            add(parse_uri(line))

    ws_cands = [n for n in candidates if n["network"] == "ws"]
    xhttp_cands = [n for n in candidates if n["network"] == "xhttp"][:120]
    print(f"[1/2] Probing {len(ws_cands)} WS + {len(xhttp_cands)} XHTTP clean TLS-443 candidates...")
    with concurrent.futures.ThreadPoolExecutor(max_workers=120) as ex:
        ws_alive = [r for r in ex.map(probe_ws101, ws_cands) if r is not None]
    ws_alive.sort(key=lambda x: x[0])
    to_verify = ws_alive[:250] + [(0.5, n) for n in xhttp_cands]
    print(f"[2/2] Verifying {len(ws_alive[:250])} WS + {len(xhttp_cands)} XHTTP nodes end-to-end via mihomo...")

    verified = verify_with_mihomo(to_verify)
    dedup, used_hosts, root_used = [], set(), {}
    for ms, node in verified:
        hk = _host_of(node)
        rk = _root_domain(hk)
        if hk not in used_hosts and root_used.get(rk, 0) < 3:
            used_hosts.add(hk)
            root_used[rk] = root_used.get(rk, 0) + 1
            dedup.append((ms, node))
    dedup = dedup[:50]

    if not dedup:
        print("WARN: No verified nodes found in this run; preserving existing ucretsiz-ws443.yaml")
        return

    top = []
    for idx, (ms, node) in enumerate(dedup, 1):
        c = dict(node)
        tag = "XH" if c["network"] == "xhttp" else "WS"
        c["name"] = f"{tag}-{idx:02d}-{c['type']}-{ms}ms-{c['server'][:14]}"
        top.append(c)

    ts = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())
    OUT_FILE.write_text(
        f"# updated: {ts}\n" + yaml.safe_dump({"proxies": top}, sort_keys=False, allow_unicode=True),
        encoding="utf-8",
    )

    names = [c["name"] for c in top]
    full_cfg = {
        "mixed-port": 7890,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "info",
        "ipv6": False,
        "tcp-concurrent": True,
        "keep-alive-idle": 15,
        "keep-alive-interval": 15,
        "unified-delay": True,
        "dns": {
            "enable": True,
            "ipv6": False,
            "enhanced-mode": "fake-ip",
            "fake-ip-range": "198.18.0.1/16",
            "fake-ip-filter": ["*.lan", "*.local", "*.arpa", "+.msftconnecttest.com", "+.msftncsi.com", "time.*.com", "ntp.*.com"],
            "default-nameserver": ["system", "1.1.1.1", "8.8.8.8"],
            "proxy-server-nameserver": ["system", "1.1.1.1", "8.8.8.8"],
            "direct-nameserver": ["system"],
            "nameserver": ["1.1.1.1", "8.8.8.8", "system"],
        },
        "proxies": top,
        "proxy-groups": [
            {"name": "PROXY", "type": "select", "proxies": ["Otomatik-En-Hizli", "Otomatik-Yedek", "DIRECT"] + names},
            {"name": "Otomatik-En-Hizli", "type": "url-test", "lazy": False, "proxies": names, "url": "https://www.gstatic.com/generate_204", "expected-status": 204, "interval": 20, "timeout": 5000, "tolerance": 40, "max-failed-times": 1},
            {"name": "Otomatik-Yedek", "type": "fallback", "lazy": False, "proxies": names, "url": "https://www.gstatic.com/generate_204", "expected-status": 204, "interval": 20, "timeout": 5000, "max-failed-times": 1},
        ],
        "rules": [
            "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT",
            "DOMAIN-SUFFIX,gov.tr,DIRECT",
            "DOMAIN-SUFFIX,edu.tr,DIRECT",
            "DOMAIN-SUFFIX,garantibbva.com.tr,DIRECT",
            "DOMAIN-SUFFIX,isbank.com.tr,DIRECT",
            "DOMAIN-SUFFIX,ziraatbank.com.tr,DIRECT",
            "DOMAIN-SUFFIX,yapikredi.com.tr,DIRECT",
            "DOMAIN-SUFFIX,akbank.com,DIRECT",
            "DOMAIN-SUFFIX,vakifbank.com.tr,DIRECT",
            "DOMAIN-SUFFIX,halkbank.com.tr,DIRECT",
            "DOMAIN-SUFFIX,qnb.com.tr,DIRECT",
            "DOMAIN-SUFFIX,enpara.com,DIRECT",
            "DOMAIN-SUFFIX,papara.com,DIRECT",
            "IP-CIDR,150.171.0.0/16,DIRECT,no-resolve",
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
            "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
            "MATCH,PROXY",
        ],
    }
    pathlib.Path("okul-tam.yaml").write_text(
        f"# updated: {ts}\n" + yaml.safe_dump(full_cfg, sort_keys=False, allow_unicode=True),
        encoding="utf-8",
    )
    print(f"SUCCESS: Saved {len(top)} verified TLS-443 nodes + okul-tam.yaml (best: {dedup[0][0]} ms, worst: {dedup[-1][0]} ms)")


if __name__ == "__main__":
    main()
