import base64
import random
import socket
import threading
import time
import dns.message
import dns.rdatatype
import requests

# Signature: 10701
LISTEN_HOST = "127.0.0.1"
LISTEN_PORT = 10701

IS_LOGGING = False
SOCKET_TIMEOUT = 18
ACCEPT_SLEEP = 0.002
FIRST_DATA_TIMEOUT = 2.5

# پروفایل‌های استراتژی ارسال بسته اول (از کم‌تاخیرترین به مقاوم‌ترین)
STRATEGIES = [
    {"name": "fast_direct", "mode": "direct", "sni_step": 0, "fallback_frags": 0, "sleep": 0.0},
    {"name": "smart_sni_light", "mode": "smart_sni", "sni_step": 6, "fallback_frags": 6, "sleep": 0.0002},
    {"name": "smart_sni_deep", "mode": "smart_sni", "sni_step": 2, "fallback_frags": 18, "sleep": 0.0006},
]

DOH_ENDPOINTS = [
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/dns-query",
    "https://sky.rethinkdns.com/dns-query",
]

OFFLINE_DNS = {
    "cloudflare-dns.com": ["1.1.1.1", "1.0.0.1"],
    "dns.google": ["8.8.8.8", "8.8.4.4"],
    "sky.rethinkdns.com": ["172.67.162.27", "104.21.48.10"],
}

STATE_LOCK = threading.Lock()
DNS_CACHE = {}          # host -> {"ips": [...], "best_ip": ..., "expires": ...}
HOST_STRATEGY = {}      # (net_tag, host) -> {"strategy_idx": int, "scores": {name: float}, "updated": float}
NET_PROFILE = {         # تشخیص کیفیت اینترنت لحظه‌ای
    "tag": "unknown",
    "rtt_ms": 250.0,
    "last_probe": 0.0,
}


def log(msg):
    if IS_LOGGING:
        print(msg)


class NetworkMonitor:
    """تشخیص وضعیت اینترنت و سرعت پایه شبکه بدون نیاز به تنظیم دستی."""

    def __init__(self):
        self.probe_targets = [
            ("1.1.1.1", 443),
            ("8.8.8.8", 443),
        ]

    def get_network_state(self):
        now = time.time()
        with STATE_LOCK:
            if now - NET_PROFILE["last_probe"] < 15.0:
                return dict(NET_PROFILE)

        samples = []
        for host, port in self.probe_targets:
            t0 = time.perf_counter()
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(1.5)
            try:
                s.connect((host, port))
                dt_ms = (time.perf_counter() - t0) * 1000.0
                samples.append(dt_ms)
            except Exception:
                pass
            finally:
                try:
                    s.close()
                except Exception:
                    pass

        if samples:
            avg_rtt = sum(samples) / len(samples)
            if avg_rtt < 90:
                tag = "fast_net"
            elif avg_rtt < 220:
                tag = "normal_net"
            else:
                tag = "congested_net"
        else:
            avg_rtt = 999.0
            tag = "degraded_net"

        with STATE_LOCK:
            NET_PROFILE["tag"] = tag
            NET_PROFILE["rtt_ms"] = round(avg_rtt, 1)
            NET_PROFILE["last_probe"] = now
            return dict(NET_PROFILE)


class SmartStrategyEngine:
    """امتیازدهی به استراتژی‌ها و جایگزینی خودکار گزینه بهتر برای هر هاست."""

    def pick_strategy(self, net_tag: str, host: str):
        key = (net_tag, host)
        with STATE_LOCK:
            entry = HOST_STRATEGY.get(key)
            if not entry:
                start_idx = 0 if net_tag == "fast_net" else 1
                scores = {st["name"]: 50.0 for st in STRATEGIES}
                entry = {
                    "strategy_idx": start_idx,
                    "scores": scores,
                    "updated": time.time(),
                }
                HOST_STRATEGY[key] = entry
            return STRATEGIES[entry["strategy_idx"]]

    def record_outcome(self, net_tag: str, host: str, strategy_name: str, success: bool, latency_ms: float):
        key = (net_tag, host)
        with STATE_LOCK:
            entry = HOST_STRATEGY.get(key)
            if not entry:
                return
            current_score = entry["scores"].get(strategy_name, 50.0)
            if success:
                speed_bonus = max(1.0, 25.0 - (latency_ms / 40.0))
                new_score = min(100.0, current_score + speed_bonus)
            else:
                new_score = max(0.0, current_score - 30.0)

            entry["scores"][strategy_name] = round(new_score, 2)
            entry["updated"] = time.time()

            best_name = max(entry["scores"], key=lambda k: entry["scores"][k])
            if entry["scores"][best_name] > entry["scores"][STRATEGIES[entry["strategy_idx"]]["name"]] + 8.0:
                for idx, st in enumerate(STRATEGIES):
                    if st["name"] == best_name:
                        entry["strategy_idx"] = idx
                        log(f"[ADAPT] {host} ({net_tag}) -> switched to {best_name} (scores={entry['scores']})")
                        break
            elif not success:
                next_idx = (entry["strategy_idx"] + 1) % len(STRATEGIES)
                entry["strategy_idx"] = next_idx
                log(f"[FAILOVER] {host} ({net_tag}) -> fallback to {STRATEGIES[next_idx]['name']}")


def find_sni_span(data: bytes):
    try:
        if len(data) < 43 or data[0] != 0x16:
            return None
        idx = 5
        if data[idx] != 0x01:
            return None
        idx += 4 + 2 + 32
        if idx >= len(data):
            return None
        session_id_len = data[idx]
        idx += 1 + session_id_len
        if idx + 2 > len(data):
            return None
        cipher_suites_len = int.from_bytes(data[idx:idx + 2], "big")
        idx += 2 + cipher_suites_len
        if idx >= len(data):
            return None
        comp_methods_len = data[idx]
        idx += 1 + comp_methods_len
        if idx + 2 > len(data):
            return None
        extensions_len = int.from_bytes(data[idx:idx + 2], "big")
        idx += 2
        end_ext = min(len(data), idx + extensions_len)

        while idx + 4 <= end_ext:
            ext_type = int.from_bytes(data[idx:idx + 2], "big")
            ext_len = int.from_bytes(data[idx + 2:idx + 4], "big")
            ext_data_start = idx + 4
            ext_data_end = min(end_ext, ext_data_start + ext_len)

            if ext_type == 0x0000 and ext_data_end - ext_data_start >= 5:
                list_len = int.from_bytes(data[ext_data_start:ext_data_start + 2], "big")
                p = ext_data_start + 2
                limit = min(ext_data_end, p + list_len)
                while p + 3 <= limit:
                    name_type = data[p]
                    name_len = int.from_bytes(data[p + 1:p + 3], "big")
                    name_start = p + 3
                    name_end = min(limit, name_start + name_len)
                    if name_type == 0 and name_end > name_start:
                        return (name_start, name_end)
                    p = name_end
            idx = ext_data_end
    except Exception:
        return None
    return None


def send_with_strategy(data: bytes, sock: socket.socket, strategy: dict, net_tag: str):
    n = len(data)
    if n == 0:
        return
    mode = strategy["mode"]
    if mode == "direct" or n == 1:
        sock.sendall(data)
        return

    sleep_sec = strategy["sleep"] * (0.5 if net_tag == "congested_net" else 1.0)
    split_points = set()

    if mode == "smart_sni":
        sni_span = find_sni_span(data)
        if sni_span is not None:
            sni_start, sni_end = sni_span
            step = max(1, strategy["sni_step"])
            if 1 < sni_start < n:
                split_points.add(sni_start)
            pos = sni_start + step
            while pos < sni_end and pos < n:
                split_points.add(pos)
                pos += step
            if 1 < sni_end < n:
                split_points.add(sni_end)

    if not split_points:
        count = min(strategy["fallback_frags"], max(1, n - 1))
        for p in random.sample(range(1, n), count):
            split_points.add(p)

    prev = 0
    for pt in sorted(p for p in split_points if 0 < p < n):
        sock.sendall(data[prev:pt])
        prev = pt
        if sleep_sec > 0:
            time.sleep(sleep_sec)
    if prev < n:
        sock.sendall(data[prev:n])


class SmartDnsResolver:
    def __init__(self):
        self.session = requests.Session()
        self.proxy = {
            "http": f"http://{LISTEN_HOST}:{LISTEN_PORT}",
            "https": f"http://{LISTEN_HOST}:{LISTEN_PORT}",
        }

    def _query_all_a(self, endpoint: str, server_name: str, use_proxy: bool):
        q = dns.message.make_query(server_name, "A")
        wire = q.to_wire()
        b64 = base64.urlsafe_b64encode(wire).decode("utf-8").rstrip("=")
        resp = self.session.get(
            endpoint,
            params={"dns": b64},
            headers={"accept": "application/dns-message", "content-type": "application/dns-message"},
            proxies=(self.proxy if use_proxy else None),
            timeout=5,
        )
        ips = []
        if resp.status_code == 200 and "application/dns-message" in resp.headers.get("content-type", ""):
            ans = dns.message.from_wire(resp.content)
            for rrset in ans.answer:
                if rrset.rdtype == dns.rdatatype.A:
                    for item in rrset:
                        ips.append(item.address)
        return ips

    def get_candidate_ips(self, server_name: str):
        try:
            socket.inet_aton(server_name)
            return [server_name]
        except OSError:
            pass

        now = time.time()
        with STATE_LOCK:
            cached = DNS_CACHE.get(server_name)
            if cached and cached["expires"] > now:
                ordered = list(cached["ips"])
                if cached.get("best_ip") in ordered:
                    ordered.remove(cached["best_ip"])
                    ordered.insert(0, cached["best_ip"])
                return ordered

        ips = []
        for ep in DOH_ENDPOINTS:
            try:
                found = self._query_all_a(ep, server_name, use_proxy=True)
                if found:
                    ips = found
                    break
            except Exception:
                pass

        if not ips:
            for ep in DOH_ENDPOINTS:
                try:
                    found = self._query_all_a(ep, server_name, use_proxy=False)
                    if found:
                        ips = found
                        break
                except Exception:
                    pass

        if not ips and server_name in OFFLINE_DNS:
            ips = list(OFFLINE_DNS[server_name])

        if ips:
            with STATE_LOCK:
                DNS_CACHE[server_name] = {
                    "ips": ips,
                    "best_ip": ips[0],
                    "expires": now + 180.0,
                }
        return ips

    def mark_best_ip(self, server_name: str, ip: str):
        with STATE_LOCK:
            if server_name in DNS_CACHE:
                DNS_CACHE[server_name]["best_ip"] = ip


def pipe_downstream(backend_sock: socket.socket, client_sock: socket.socket):
    try:
        while True:
            data = backend_sock.recv(32768)
            if not data:
                break
            client_sock.sendall(data)
    except Exception:
        pass
    finally:
        for s in (backend_sock, client_sock):
            try:
                s.close()
            except Exception:
                pass


def parse_connect_target(header_bytes: bytes):
    first_line = header_bytes.split(b"\r\n", 1)[0].decode("latin-1", errors="ignore")
    target = first_line.split()[1]
    if target.startswith("[") and "]:" in target:
        host, port_str = target[1:].split("]:", 1)
    elif ":" in target:
        host, port_str = target.rsplit(":", 1)
    else:
        host, port_str = target, "443"
    return host.strip(), int(port_str.strip())


class AdaptiveProxyServer:
    def __init__(self, host: str, port: int):
        self.net_mon = NetworkMonitor()
        self.engine = SmartStrategyEngine()
        self.resolver = SmartDnsResolver()
        self.host = host
        self.port = port
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((self.host, self.port))

    def listen(self):
        self.sock.listen(256)
        while True:
            try:
                client_sock, _ = self.sock.accept()
                client_sock.settimeout(SOCKET_TIMEOUT)
                threading.Thread(target=self.handle_client, args=(client_sock,), daemon=True).start()
                if ACCEPT_SLEEP > 0:
                    time.sleep(ACCEPT_SLEEP)
            except Exception:
                pass

    def _connect_fastest_ip(self, host: str, port: int):
        candidates = self.resolver.get_candidate_ips(host)
        if not candidates:
            return None, None

        for ip in candidates:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(5.0)
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            t0 = time.perf_counter()
            try:
                s.connect((ip, port))
                s.settimeout(SOCKET_TIMEOUT)
                rtt = (time.perf_counter() - t0) * 1000.0
                self.resolver.mark_best_ip(host, ip)
                return s, rtt
            except Exception:
                try:
                    s.close()
                except Exception:
                    pass
        return None, None

    def handle_client(self, client_sock: socket.socket):
        backend_sock = None
        net_state = self.net_mon.get_network_state()
        net_tag = net_state["tag"]
        host = ""
        strategy = STRATEGIES[1]

        try:
            head = client_sock.recv(16384)
            if not head:
                client_sock.close()
                return

            if not head.startswith(b"CONNECT "):
                if head.startswith((b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ")):
                    first_line = head.split(b"\r\n", 1)[0].decode("latin-1", errors="ignore")
                    parts = first_line.split()
                    if len(parts) >= 2 and parts[1].startswith("http://"):
                        https_url = "https://" + parts[1][len("http://"):]
                        resp = (
                            f"HTTP/1.1 302 Found\r\nLocation: {https_url}\r\n"
                            f"Proxy-agent: AdaptiveGuard-10701\r\nContent-Length: 0\r\n\r\n"
                        ).encode("latin-1")
                        client_sock.sendall(resp)
                        client_sock.close()
                        return
                client_sock.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                client_sock.close()
                return

            host, port = parse_connect_target(head)
            backend_sock, connect_rtt = self._connect_fastest_ip(host, port)
            if backend_sock is None:
                client_sock.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                client_sock.close()
                return

            client_sock.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")

            strategy = self.engine.pick_strategy(net_tag, host)
            client_sock.settimeout(FIRST_DATA_TIMEOUT)
            try:
                first_data = client_sock.recv(16384)
            except socket.timeout:
                first_data = b""
            finally:
                client_sock.settimeout(SOCKET_TIMEOUT)

            if not first_data:
                client_sock.close()
                backend_sock.close()
                return

            threading.Thread(target=pipe_downstream, args=(backend_sock, client_sock), daemon=True).start()

            t_send = time.perf_counter()
            send_with_strategy(first_data, backend_sock, strategy, net_tag)
            send_rtt = (time.perf_counter() - t_send) * 1000.0
            self.engine.record_outcome(net_tag, host, strategy["name"], True, connect_rtt + send_rtt)

            while True:
                data = client_sock.recv(32768)
                if not data:
                    break
                backend_sock.sendall(data)

        except Exception as e:
            log(f"Client error ({host}): {repr(e)}")
            if host:
                self.engine.record_outcome(net_tag, host, strategy["name"], False, 999.0)
            for s in (client_sock, backend_sock):
                if s is not None:
                    try:
                        s.close()
                    except Exception:
                        pass


def main():
    print(f"AdaptiveGuard [10701] listening on {LISTEN_HOST}:{LISTEN_PORT}")
    AdaptiveProxyServer(LISTEN_HOST, LISTEN_PORT).listen()
