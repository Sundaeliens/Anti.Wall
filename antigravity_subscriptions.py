"""User-managed Clash subscriptions for the Antigravity node picker."""

import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import time
from contextlib import contextmanager, nullcontext
from urllib.parse import quote, urlsplit, urlunsplit
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from antigravity_settings import atomic_write as _atomic_write, config_dir


_CACHE_DIGEST = re.compile(r"[0-9a-f]{64}")
_MAX_BYTES = 16 * 1024 * 1024


class DownloadError(ValueError):
    """A failed request may be retried via another route, unlike a disk error."""


def _safe_filename(value):
    return bool(value and value not in (".", "..") and Path(value).name == value
                and not any(c in value for c in '/\\:*?"<>|') and not Path(value).is_reserved()
                and not value.endswith((".", " ")))


def _request_url(source):
    try:
        if any(c.isspace() or ord(c) < 32 for c in source):
            raise ValueError
        parts = urlsplit(source)
        if parts.scheme not in ("http", "https") or not parts.hostname or parts.username is not None:
            raise ValueError
        host = parts.hostname.encode("idna").decode("ascii")
        if ":" in host:
            host = "[" + host + "]"
        if parts.port is not None:
            host += ":" + str(parts.port)
        path = quote(parts.path, safe="/%:@!$&'()*+,;=-._~")
        query = quote(parts.query, safe="/?%:@!$&'()*+,;=-._~")
        return urlunsplit((parts.scheme, host, path, query, ""))
    except (ValueError, UnicodeError):
        raise ValueError("请输入有效的 HTTP 或 HTTPS 订阅链接。") from None


class _SubscriptionRedirect(HTTPRedirectHandler):
    # The portable build uses Python 3.9, whose default handler lacks 308.
    http_error_308 = HTTPRedirectHandler.http_error_302

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if req.type == "https" and urlsplit(newurl).scheme.lower() == "http":
            fp.close()
            raise ValueError("拒绝将 HTTPS 订阅重定向到明文 HTTP。")
        if code == 308:
            code = 307
        return super().redirect_request(req, fp, code, msg, headers, _request_url(newurl))


class _SelectedNodeProxy(ProxyHandler):
    """Keep every request, including redirects, on the chosen loopback listener."""

    def __init__(self, port):
        super().__init__({})
        self.address = f"127.0.0.1:{port}"

    def http_open(self, request):
        # ProxyHandler.proxy_open would honor NO_PROXY and Windows bypass rules.
        # HTTPSHandler establishes its TLS tunnel to the original host.
        request.set_proxy(self.address, "http")

    https_open = http_open


@contextmanager
def _subscription_response(source, proxy_port=None, *, local=False):
    """Use the same request settings for quota lookups and provider downloads."""
    request = Request(_request_url(source), headers={"User-Agent": "clash.meta", "Accept-Encoding": "identity"})
    handlers = [_SubscriptionRedirect()]
    if proxy_port is not None:
        handlers.append(_SelectedNodeProxy(proxy_port))
    elif local:
        # An explicit local download must not inherit WinINET or HTTP_PROXY.
        handlers.append(ProxyHandler({}))
    try:
        opener = build_opener(*handlers)
    except FileNotFoundError:
        raise ValueError("下载组件缺少运行文件，连接尚未发出。请更新节点选择器。") from None
    try:
        with opener.open(request, timeout=8) as response:
            yield response
    except (OSError, ValueError, EOFError, http.client.HTTPException) as exc:
        if isinstance(exc, HTTPError):
            exc.close()
        status = getattr(exc, "code", None)
        cause = getattr(exc, "reason", exc)
        if isinstance(status, int):
            reason = f"服务器返回 HTTP {status}"
        elif isinstance(cause, ssl.SSLCertVerificationError):
            reason = "服务器 TLS 证书校验失败"
        elif isinstance(cause, socket.gaierror):
            reason = "无法解析服务器域名"
        elif isinstance(cause, TimeoutError):
            reason = "连接或读取响应超时"
        elif isinstance(cause, (EOFError, http.client.IncompleteRead)):
            reason = "订阅内容接收不完整"
        else:
            # Exception text may contain the private subscription URL.
            code = getattr(cause, "winerror", None) or getattr(cause, "errno", None)
            reason = type(cause).__name__ + (f" {code}" if isinstance(code, int) else "")
        raise ValueError(f"未能下载订阅（{reason}）。") from None


def _download(source, proxy_port=None, *, with_header=False):
    deadline = time.monotonic() + 15
    with _subscription_response(source, proxy_port, local=True) as response:
        data = bytearray()
        length = response.headers.get("Content-Length", "").strip()
        while len(data) <= _MAX_BYTES:
            if time.monotonic() >= deadline:
                raise TimeoutError
            block = response.read1(min(65536, _MAX_BYTES + 1 - len(data)))
            if not block:
                break
            data.extend(block)
        if len(data) <= _MAX_BYTES and length.isdecimal() and len(data) != int(length):
            raise EOFError
        header = response.headers.get("Subscription-Userinfo")
    if len(data) > _MAX_BYTES:
        raise ValueError("订阅文件超过 16 MB。")
    if not data.strip():
        raise ValueError("订阅返回了空文件。")
    # Only the node provider parser consumes this payload. The private core
    # never loads subscription-supplied routing rules, scripts or listeners.
    return (data, header) if with_header else data


def _clash_items(text):
    # Only read fields of the profile itself and its immediate quota block.
    # Never copy subscription URLs, scripts or nested options out of Verge.
    records = []
    indent = None
    in_extra = False
    for line in text.splitlines():
        content = line.lstrip(" ")
        depth = len(line) - len(content)
        if content.startswith("- uid:") and (indent is None or depth == indent):
            indent = depth
            records.append({})
            in_extra = False
        elif records and content and not content.startswith("#"):
            key, _, value = content.partition(":")
            if depth == indent + 2:
                in_extra = key == "extra" and not value.strip()
                if key not in ("type", "name", "file", "updated"):
                    continue
            elif not (in_extra and depth == indent + 4 and key in ("upload", "download", "total", "expire")):
                continue
            value = value.strip()
            if value.startswith('"'):
                try:
                    value = json.loads(value)
                except ValueError:
                    continue
                if not isinstance(value, str):
                    continue
            elif value.startswith("'") and value.endswith("'"):
                value = value[1:-1].replace("''", "'")
            records[-1][key] = value
    return records


class SubscriptionStore:
    def __init__(self, data_dir=None, verge_dir=None):
        self.data_dir = Path(data_dir) if data_dir is not None else config_dir()
        self.verge_dir = (Path(verge_dir) if verge_dir is not None else
                          Path(os.environ["APPDATA"]) / "io.github.clash-verge-rev.clash-verge-rev")
        self.config = self.data_dir / "subscriptions.json"
        self.cache_dir = self.data_dir / "providers"
        self._quotas = {}

    def imports(self):
        try:
            text = (self.verge_dir / "profiles.yaml").read_text(encoding="utf-8-sig")
        except (OSError, UnicodeError):
            return {}
        result = {}
        for entry in _clash_items(text):
            filename = entry.get("file", "")
            if entry.get("type") not in ("remote", "local") or not _safe_filename(filename):
                continue
            if (self.verge_dir / "profiles" / filename).is_file():
                name = entry.get("name")
                result[filename] = name if name and name != "null" else Path(filename).stem
        return result

    def load(self):
        try:
            data = self.config.read_text(encoding="utf-8")
        except FileNotFoundError:
            return []
        try:
            entries = self._validate(json.loads(data))
        except (ValueError, TypeError):
            raise ValueError("本机订阅配置无法读取，请检查 subscriptions.json。") from None
        # Older saved Clash entries only referenced Verge's file. Adopt the
        # available originals once; keep missing entries editable in the manager.
        migrated = False
        for entry in entries:
            if entry["kind"] == "clash" and "cache" not in entry:
                try:
                    payload = self._read_clash(entry)
                except ValueError:
                    continue
                entry["cache"] = self._store_payload(payload)
                migrated = True
        if migrated:
            self.save(entries)
        return entries

    def _validate(self, entries):
        if not isinstance(entries, list):
            raise ValueError("无效的订阅列表。")
        clean = []
        names, ids = set(), set()
        for row in entries:
            if not isinstance(row, dict) or not all(isinstance(row.get(k), str) for k in ("id", "name", "kind", "source")):
                raise ValueError("订阅缺少名称、来源或标识。")
            entry = {k: row[k].strip() for k in ("id", "name", "kind", "source")}
            name, source = entry["name"], entry["source"]
            if not name or any(ord(ch) < 32 for ch in name):
                raise ValueError("订阅名称不能为空，也不能包含换行或控制字符。")
            if name.casefold() in names:
                raise ValueError("订阅名称已存在，请使用其他名称。")
            if not entry["id"] or entry["id"] in ids:
                raise ValueError("订阅标识为空或重复。")
            names.add(name.casefold())
            ids.add(entry["id"])
            if entry["kind"] == "clash":
                if not _safe_filename(source):
                    raise ValueError("请选择有效的本机 Clash 订阅。")
            elif entry["kind"] == "url":
                _request_url(source)
            else:
                raise ValueError("未知的订阅来源。")
            digest = row.get("cache")
            if digest:
                if not isinstance(digest, str) or not _CACHE_DIGEST.fullmatch(digest):
                    raise ValueError("订阅缓存索引无效。")
                entry["cache"] = digest
            stamp = row.get("updated_at")
            if type(stamp) is int and 0 < stamp < 253402300800:
                entry["updated_at"] = stamp
            clean.append(entry)
        return clean

    def prepare(self, entries, prior_entries, *, refresh_ids=(), proxy_route=None):
        from antigravity_quota import fetch_quota, parse_header

        self._quotas = {}
        quotas = {}
        entries = self._validate(entries)
        previous = {entry["id"]: entry for entry in prior_entries}
        refresh_ids = set(refresh_ids)
        pending = []
        for entry in entries:
            old = previous.get(entry["id"], {})
            entry.pop("cache", None)
            entry.pop("updated_at", None)
            if (entry["id"] not in refresh_ids and old.get("kind") == entry["kind"]
                    and old.get("source") == entry["source"]):
                if old.get("cache"):
                    entry["cache"] = old["cache"]
                    if old.get("updated_at"):
                        entry["updated_at"] = old["updated_at"]
                continue
            pending.append(entry)
        needs_proxy = proxy_route is not None and any(entry["kind"] == "url" for entry in pending)
        with (proxy_route if needs_proxy else nullcontext()) as port:
            for entry in pending:
                if entry["kind"] == "clash":
                    payload = self._read_clash(entry)
                else:
                    try:
                        payload, header = _download(entry["source"], port, with_header=True)
                    except (OSError, ValueError) as exc:
                        raise DownloadError(str(exc)) from None
                entry["cache"] = self._store_payload(payload)
                try:
                    quotas[entry["id"]] = (fetch_quota(entry, self.verge_dir) if entry["kind"] == "clash"
                                           else parse_header(header))
                except (OSError, ValueError):
                    # A bad counter must not invalidate a working node list.
                    quotas[entry["id"]] = None
        self._quotas = quotas
        return entries

    def take_quotas(self):
        """Consume metadata from the last successfully prepared update once."""
        quotas, self._quotas = self._quotas, {}
        return quotas

    def _read_clash(self, entry):
        try:
            payload = (self.verge_dir / "profiles" / entry["source"]).read_bytes()
        except OSError:
            raise ValueError(f"无法读取「{entry['name']}」的 Clash 源文件，请重新选择。") from None
        if not payload.strip():
            raise ValueError(f"「{entry['name']}」的 Clash 源文件为空。")
        return payload

    def _store_payload(self, payload):
        digest = hashlib.sha256(payload).hexdigest()
        destination = self._cache_path(digest)
        if not destination.is_file():
            _atomic_write(destination, payload)
        return digest

    def _cache_path(self, digest):
        return self.cache_dir / (digest + ".yaml")

    def profiles(self, entries):
        profiles = {}
        for entry in self._validate(entries):
            if entry.get("cache"):
                path = self._cache_path(entry["cache"])
                if path.is_file():
                    profiles[entry["name"]] = path
        return profiles

    def save(self, entries):
        entries = self._validate(entries)
        data = json.dumps(entries, ensure_ascii=False, indent=2).encode("utf-8")
        _atomic_write(self.config, data)

    def prune(self, entries):
        keep = {entry.get("cache") for entry in entries}
        for path in self.cache_dir.glob("*.yaml"):
            if _CACHE_DIGEST.fullmatch(path.stem) and path.stem not in keep:
                try:
                    path.unlink()
                except OSError:
                    pass  # A running core may still hold an earlier generation.
