"""Account quota metadata. No provider payloads, credentials, or refresh side effects."""

from pathlib import Path
import re
import time

from antigravity_subscriptions import _clash_items, _subscription_response


_COUNTERS = ("upload", "download", "total")


def _number(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,20}", value):
        raise ValueError("订阅流量信息无效。")
    return int(value)


def _quota(fields, updated):
    if not all(key in fields for key in _COUNTERS):
        return None
    upload, download, total = (_number(fields[key]) for key in _COUNTERS)
    if not total:  # Unknown or unlimited. Never invent a percentage.
        return None
    # Some providers send a literal "expire=" for plans with no end date.
    # An optional date must not discard three valid byte counters.
    raw_expiry = fields.get("expire", "")
    expire = int(raw_expiry) if re.fullmatch(r"[0-9]{1,12}", raw_expiry) else 0
    return dict(used=upload + download, total=total, expire=expire or None, updated=updated)


def parse_header(header):
    """Parse bytes from a Subscription-Userinfo HTTP response header."""
    if not header:
        return None
    fields = {}
    for part in re.split(r"[;,]", header):
        key, _, value = part.partition("=")
        key = key.strip().lower()
        if key in _COUNTERS or key == "expire":
            if key in fields:
                raise ValueError("订阅流量信息存在重复字段。")
            fields[key] = value.strip()
    return _quota(fields, int(time.time()))


def fetch_quota(entry, verge_dir, *, proxy_port=None, local=False):
    """Read one source. The caller runs this blocking operation off the UI thread."""
    if entry["kind"] == "url":
        # Many providers only emit the usage header for GET. Close immediately
        # after the final response headers, without reading the subscription.
        with _subscription_response(entry["source"], proxy_port, local=local) as response:
            header = response.headers.get("Subscription-Userinfo")
        return parse_header(header)
    if entry["kind"] != "clash":
        raise ValueError("未知的订阅来源。")
    try:
        text = (Path(verge_dir) / "profiles.yaml").read_text(encoding="utf-8-sig")
    except (OSError, UnicodeError):
        raise ValueError("无法读取 Clash 订阅流量记录。") from None
    for record in _clash_items(text):
        if record.get("file") == entry["source"] and record.get("type") in ("remote", "local"):
            updated = _number(record.get("updated", "0"))
            if not updated:
                return None
            return _quota(record, updated)
    raise ValueError("Clash 中未找到该订阅。")
