"""On-demand tests through one verified, already-running application listener."""

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
import http.client
from ipaddress import ip_address
import json
import re
import secrets
import ssl
from threading import Event
from time import monotonic

from antigravity_connection_watch import _WindowsTables
from antigravity_routes import CLIENT_PORTS
from antigravity_tun_session import _verify_peer


# No account cookies, API keys, redirects or model calls. Google has no equivalent
# to the trace endpoint; label Cloudflare as a reference only in that case.
SERVICES = {
    "claude": ("claude.ai", "api.anthropic.com"),
    "codex": ("chatgpt.com", "api.openai.com"),
    "antigravity": ("antigravity.google", "daily-cloudcode-pa.googleapis.com"),
}
TRACE = "/cdn-cgi/trace"
REFERENCE = "www.cloudflare.com"
V6 = "2606:4700:4700::1111"
COFFEE = "ip.net.coffee"
MAX_BODY = 32768


@dataclass(frozen=True)
class Reading:
    text: str
    level: str = "info"
    ip: str = ""


class RouteChanged(Exception):
    pass


def public_ip(raw):
    if not isinstance(raw, str) or "%" in raw:
        raise ValueError("invalid IP")
    addr = ip_address(raw)
    if not addr.is_global or addr.is_multicast or addr.is_reserved:
        raise ValueError("not a public address")
    return str(addr)


def trace_ip(body):
    fields = dict(line.split("=", 1) for line in body.decode("ascii", "replace").splitlines() if "=" in line)
    ip = public_ip(fields.get("ip"))
    country = fields.get("loc", "").upper()
    return ip, country if re.fullmatch("[A-Z]{2}", country) else ""


def error_label(exc):
    if isinstance(exc, TimeoutError):
        return "连接超时"
    if isinstance(exc, ssl.SSLCertVerificationError):
        return "证书校验失败"
    if isinstance(exc, ssl.SSLError):
        return "TLS 握手失败"
    if isinstance(exc, ConnectionRefusedError):
        return "端口拒绝连接"
    if isinstance(exc, (OSError, http.client.HTTPException)):
        return "连接中断"
    return "未取得有效数据"


def tunnel_request(port, host, path, timeout, context, *, verify_peer, head=False):
    # set_tunnel passes the original hostname to the local proxy. Never use
    # urllib's ambient proxy settings or resolve the target with local DNS.
    connection = http.client.HTTPSConnection("127.0.0.1", port, timeout=timeout, context=context)
    # http.client sends CONNECT (including the hostname) as soon as the
    # socket factory returns. Pin the actual peer before it sees any data.
    connect = connection._create_connection

    def checked_socket(*args, **kwargs):
        sock = connect(*args, **kwargs)
        try:
            verify_peer(sock)
        except Exception:
            sock.close()
            raise
        return sock

    connection._create_connection = checked_socket
    authority = f"[{host}]" if ":" in host else host
    try:
        connection.set_tunnel(host, 443, headers={"Host": authority + ":443"})
        connection.request("HEAD" if head else "GET", path,
                           headers={"Host": authority, "Connection": "close", "Accept-Encoding": "identity"})
        response = connection.getresponse()
        data = b"" if head or response.status != 200 else response.read(MAX_BODY + 1)
        if len(data) > MAX_BODY:
            raise ValueError("oversized response")
        return response.status, data
    finally:
        connection.close()


class Diagnostic:
    def __init__(self, client, core, choice, identities, *, dns=False, reputation=False):
        if client not in SERVICES or not core or not choice:
            raise ValueError("请先选择节点并开启该应用的专用代理。")
        if core.client != client or core.port != CLIENT_PORTS[client]:
            raise ValueError("应用与专用端口不匹配。")
        self.client, self.core, self.choice = client, core, choice
        self.process = core.process
        self.identities = identities
        self.dns, self.reputation = dns, reputation
        self.cancel = Event()

    def verify(self, *, listener=False):
        try:
            if (self.cancel.is_set() or not self.process or self.core.process is not self.process
                    or self.process.poll() is not None or self.core.port != CLIENT_PORTS[self.client]
                    or (listener and (not self.core._owns_listener()
                                      or not self.core._owns_port(self.core.control_port)))
                    or self.core.selected() != self.choice):
                raise RouteChanged()
        except Exception:
            self.cancel.set()
            raise RouteChanged() from None

    def check_peer(self, sock):
        try:
            _verify_peer(_WindowsTables(), sock, self.process.pid)
        except Exception:
            self.cancel.set()
            raise RouteChanged() from None
        self.verify()

    def get(self, host, path, timeout=10, *, head=False):
        if self.cancel.is_set():
            raise RouteChanged()
        return tunnel_request(self.core.port, host, path, timeout, self.context, verify_peer=self.check_peer, head=head)

    def endpoint(self, host):
        # The Google front page and its API may redirect, require credentials
        # or have no root resource. A handshake alone is not an authenticated test.
        trace = host in (REFERENCE, V6) or self.client != "antigravity"
        started = monotonic()
        code, body = self.get(host, TRACE if trace else "/", timeout=6 if host == V6 else 10, head=not trace)
        elapsed = round((monotonic() - started) * 1000)
        if trace and code == 200:
            try:
                ip, country = trace_ip(body)
            except ValueError:
                pass
            else:
                if host == V6 and ip_address(ip).version != 6:
                    return Reading("未取得 IPv6 出口", "warn")
                return Reading(f"{ip}  {country}  ·  {elapsed} ms", "ok", ip)
        if trace:
            return Reading(f"HTTP {code}  ·  未取得出口 IP  ·  {elapsed} ms", "warn")
        if code >= 400:
            return Reading(f"接口有响应  ·  HTTP {code}  ·  仅测根路径  ·  {elapsed} ms",
                           "info" if code in (401, 403, 404, 405) else "warn")
        return Reading(f"HTTPS 已响应  ·  HTTP {code}  ·  {elapsed} ms", "ok")

    def udp_sample(self):
        counts = _WindowsTables().udp_counts(self.identities) if self.identities else None
        if counts is None:
            return Reading("未采到应用进程，无法核对 UDP")
        return Reading(f"本机端点  IPv4 {counts[0]}  /  IPv6 {counts[1]}   ·   不能据此判定外发")

    def data(self, path):
        status, body = self.get(COFFEE, path, timeout=6)
        if status != 200:
            raise ValueError("external service unavailable")
        result = json.loads(body)
        if not isinstance(result, dict):
            raise ValueError("invalid response")
        return result

    def dns_sample(self):
        # Only query a fresh token owned by this check. A pixel HTTP timeout
        # may still result in a recorded DNS lookup at the authoritative server.
        token = secrets.token_hex(12)
        for index in (1, 2):
            try:
                self.get(f"{token}-{index}.d.ip.net.coffee", "/pixel.gif", timeout=2)
            except (OSError, http.client.HTTPException):
                pass
        for _ in range(2):
            if self.cancel.wait(1.5):
                raise RouteChanged()
            try:
                result = self.data("/api/dns/result/" + token)
            except (ValueError, OSError, http.client.HTTPException):
                continue
            servers = result.get("dns_servers")
            if isinstance(servers, list) and servers:
                ips = list(dict.fromkeys(public_ip(ip) for ip in servers[:32]))
                limit = 1 if any(":" in ip for ip in ips[:2]) else 2
                return Reading(f"{len(ips)} 个解析出口  ·  " + "、".join(ips[:limit]) + (" 等" if len(ips) > limit else ""))
        return Reading("未取得解析记录，无法判断是否泄露", "warn")

    def score(self, ip):
        result = self.data("/api/iprisk/" + public_ip(ip))
        value = result.get("trust_score")
        if type(value) not in (int, float) or not 0 <= value <= 100:
            return Reading("该出口暂无第三方评分", "warn")
        tags = [label for key, label in (("is_vpn", "VPN"), ("is_proxy", "代理"), ("is_tor", "Tor"),
                                        ("is_abuser", "滥用记录")) if result.get(key) is True]
        residential = result.get("isResidential")
        category = "住宅" if residential is True else "非住宅" if residential is False else "类型未知"
        return Reading("  ·  ".join([f"{value:g} / 100", category] + tags), "warn" if tags else "info")

    def run(self, publish):
        """Run off the controller/UI threads, returning no results after an unverified route change."""
        self.verify(listener=True)
        self.context = ssl.create_default_context()
        site, api = SERVICES[self.client]
        jobs = {"udp": (self.udp_sample,), "site": (self.endpoint, site), "api": (self.endpoint, api),
                "reference": (self.endpoint, REFERENCE), "ipv6": (self.endpoint, V6)}
        if self.dns:
            jobs["dns"] = (self.dns_sample,)
        rows = {}
        with ThreadPoolExecutor(max_workers=2, thread_name_prefix="endpoint") as pool:
            pending = {pool.submit(*function): key for key, function in jobs.items()}
            for future in as_completed(pending):
                key = pending[future]
                try:
                    result = future.result()
                except RouteChanged:
                    raise
                except Exception as exc:
                    result = Reading(error_label(exc), "warn" if key in ("ipv6", "dns", "udp") else "bad")
                rows[key] = result
                publish(key, result)
        self.verify(listener=True)
        # Never substitute a reference destination for a failed service trace.
        ip = rows["reference" if self.client == "antigravity" else "site"].ip
        if self.reputation:
            try:
                score = self.score(ip) if ip else Reading("未取得对应出口 IP，已跳过")
            except RouteChanged:
                raise
            except Exception as exc:
                score = Reading(error_label(exc), "warn")
            self.verify(listener=True)
            publish("score", score)
        return ip


class DiagnosticJobs:
    """The controller owns the route table. Pool threads only read their captured core."""
    def __init__(self, commands, events):
        self.commands, self.events = commands, events
        self.pool = ThreadPoolExecutor(max_workers=len(SERVICES), thread_name_prefix="network-check")
        self.active = {}

    def stop(self, client):
        job = self.active.pop(client, None)
        if job:
            job[1].cancel.set()
            job[2].cancel()

    def start(self, routes, watch, client, ticket, dns, reputation):
        self.stop(client)
        try:
            test = Diagnostic(client, routes.cores.get(client), routes.choice(client), watch.identities(client),
                              dns=dns, reputation=reputation)
        except ValueError as exc:
            self.events.put(("network_done", client, ticket, "", str(exc)))
            return

        def publish(key, result):
            if not test.cancel.is_set():
                self.events.put(("network_row", client, ticket, key, result))

        future = self.pool.submit(test.run, publish)
        self.active[client] = ticket, test, future
        future.add_done_callback(lambda _: self.commands.put(("network_complete", (client, ticket))))

    def check_routes(self, routes):
        for client, (ticket, test, _) in tuple(self.active.items()):
            if (routes.cores.get(client) is not test.core or test.process is not test.core.process
                    or routes.choice(client) != test.choice):
                self.stop(client)
                self.changed(client, ticket)

    def changed(self, client, ticket):
        self.events.put(("network_done", client, ticket, "", "端口或节点校验失败，本次结果已作废。"))

    def finish(self, client, ticket):
        job = self.active.get(client)
        if not job or job[0] != ticket:
            return
        _, test, future = self.active.pop(client)
        try:
            ip = future.result()
            if test.cancel.is_set() or test.process.poll() is not None:
                raise RouteChanged()
        except RouteChanged:
            self.changed(client, ticket)
        except Exception:
            self.events.put(("network_done", client, ticket, "", "未能完成检测，请稍后重试。"))
        else:
            self.events.put(("network_done", client, ticket, ip, ""))

    def close(self):
        for client in tuple(self.active):
            self.stop(client)
        self.pool.shutdown(wait=True, cancel_futures=True)
