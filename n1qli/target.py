"""Describe one HTTP request with an injection point, and send it with a payload in place."""

import json
import re
from urllib.parse import quote, urlsplit

MARKER = "INJECT"


class TargetError(Exception):
    pass


class Target:
    """A request template. The text INJECT marks where the payload goes (URL, body or a header)."""

    def __init__(self, url, method=None, data=None, headers=None, value="", raw=False):
        self.url, self.data, self.headers = url, data, dict(headers or {})
        self.method = (method or ("POST" if data is not None else "GET")).upper()
        self.value, self.raw = value, raw
        places = [MARKER in url, MARKER in (data or ""), any(MARKER in v for v in self.headers.values())]
        if sum(places) == 0:
            raise TargetError(f"no injection point: put the word {MARKER} where the tested value goes")
        if not urlsplit(url).scheme.startswith("http"):
            raise TargetError("the URL must start with http:// or https://")
        content_type = next((v for k, v in self.headers.items() if k.lower() == "content-type"), "")
        stripped = (data or "").lstrip()
        self.json_body = "json" in content_type.lower() or stripped[:1] in ("{", "[")
        if data is not None and not content_type:
            self.headers["Content-Type"] = "application/json" if self.json_body else "application/x-www-form-urlencoded"

    @classmethod
    def from_request_file(cls, path, scheme="https", value="", raw=False):
        """Read a raw HTTP request (as copied from a proxy) that contains the marker."""
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            text = handle.read().replace("\r\n", "\n")
        head, _, body = text.partition("\n\n")
        lines = head.split("\n")
        try:
            method, path_part, _ = lines[0].split(" ", 2)
        except ValueError:
            raise TargetError(f"{path}: the first line is not an HTTP request line")
        headers = dict(line.split(": ", 1) for line in lines[1:] if ": " in line)
        host = next((v for k, v in headers.items() if k.lower() == "host"), None)
        if not host:
            raise TargetError(f"{path}: no Host header")
        for name in [k for k in headers if k.lower() in ("host", "content-length", "accept-encoding", "connection")]:
            del headers[name]
        url = path_part if path_part.startswith("http") else f"{scheme}://{host}{path_part}"
        return cls(url, method, body.rstrip("\n") or None, headers, value, raw)

    def _encode_url(self, payload):
        return payload if self.raw else quote(payload, safe="")

    def _encode_body(self, payload):
        if self.raw:
            return payload
        if self.json_body:
            return json.dumps(payload)[1:-1]
        return quote(payload, safe="")

    def build(self, payload):
        url = self.url.replace(MARKER, self._encode_url(payload))
        data = self.data.replace(MARKER, self._encode_body(payload)) if self.data is not None else None
        headers = {k: v.replace(MARKER, payload) for k, v in self.headers.items()}
        headers.setdefault("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
                                         "Chrome/126.0 Safari/537.36")
        return self.method, url, headers, data

    def send(self, client, payload):
        method, url, headers, data = self.build(payload)
        return client.send(method, url, headers, data)

    @property
    def host(self):
        return urlsplit(self.url).netloc


_VOLATILE = re.compile(r"\b\d{10,}\b|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)


def fingerprint(resp):
    """A response reduced to what matters for telling TRUE from FALSE."""
    if resp.error:
        return ("error", 0, "")
    return (resp.status, len(resp.body), _VOLATILE.sub("#", resp.text))
