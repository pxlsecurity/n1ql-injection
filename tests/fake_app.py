"""A stand-in for a vulnerable application, so the tests need no database.

It understands just enough of the conditions n1qli sends: comparisons of numbers, the N1QL-only checks,
and LENGTH/SUBSTR over BASE64(<expression>) for the expressions listed in VALUES.
"""

import base64
import json
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VALUES = {
    "VERSION()": "7.6.2-N1QL",
    "(SELECT RAW d FROM `shop` d USE KEYS \"k1\")[0]": {"name": "Ключ ✓", "n": [1, 2, 3], "q": "it's \"quoted\""},
    "(SELECT RAW COUNT(*) FROM `shop` d)[0]": 7,
}
KNOWN = {"1 IS NOT MISSING": True, "ARRAY_LENGTH([1,2,3]) = 3": True, "TYPE({}) = TYPE({})": True,
         "ENCODE_JSON([1]) = ENCODE_JSON([1])": True, "1 IS MISSING": False, "ARRAY_LENGTH([1,2,3]) = 4": False,
         "IS_ARRAY({})": False}


def b64(expression):
    return base64.b64encode(json.dumps(VALUES[expression], ensure_ascii=False, separators=(",", ":")).encode()).decode()


def evaluate(condition):
    """True/False, or None for 'the database rejected it'."""
    if condition in KNOWN:
        return KNOWN[condition]
    m = re.fullmatch(r"(\d+)=(\d+)", condition)
    if m:
        return m.group(1) == m.group(2)
    m = re.fullmatch(r"LENGTH\(BASE64\((.+)\)\) > (\d+)", condition, re.S)
    if m and m.group(1) in VALUES:
        return len(b64(m.group(1))) > int(m.group(2))
    m = re.fullmatch(r"SUBSTR\(BASE64\((.+)\),(\d+),1\) > \"(.)\"", condition, re.S)
    if m and m.group(1) in VALUES:
        return b64(m.group(1))[int(m.group(2)):int(m.group(2)) + 1] > m.group(3)
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, payload):
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def handle_value(self, value, style):
        # style "string": WHERE category = '<value>'  (blind: errors look like any failure)
        # style "number": WHERE id = <value>          (true -> 200, false -> 404)
        pattern = r"^laptops' AND \((.*)\) AND '1'='1$" if style == "string" else r"^3 AND \((.*)\)$"
        union = re.match(r"^laptops' AND 1=2 UNION SELECT \"n1q\"\|\|\"S\"\|\|IFMISSINGORNULL\(BASE64\((.+)\),\"\"\)"
                         r"\|\|\"n1q\"\|\|\"E\" AS `(\w+)` -- $", value, re.S) if style == "string" else None
        if union:                                   # a row added with UNION: shown only through the field "name"
            expression, field = union.groups()
            if expression == '"ok"':
                encoded = base64.b64encode(b'"ok"').decode()
            elif expression in VALUES:
                encoded = b64(expression)
            elif expression == "MISSING":
                encoded = ""
            else:
                return self.reply(500, {"error": "something went wrong"})
            return self.reply(200, {"products": [{"name": "n1qS" + encoded + "n1qE"}] if field == "name" else [{}]})
        m = re.match(pattern, value, re.S)
        if m:
            verdict = evaluate(m.group(1))
        elif value in ("laptops", "3"):
            verdict = True
        elif re.search(r"['\"`]", value) or (style == "number" and not value.isdigit()):
            verdict = None
        else:
            verdict = False
        if verdict is None:
            return self.reply(500, {"error": "something went wrong"})
        if style == "number":
            return self.reply(200, {"name": "Tab Mini"}) if verdict else self.reply(404, {"error": "no such product"})
        return self.reply(200, {"products": [{"name": "Aero 13"}, {"name": "Aero 15 Pro"}] if verdict else []})

    def do_GET(self):
        parts = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(parts.query, keep_blank_values=True)
        if parts.path == "/products":
            return self.handle_value(query.get("category", [""])[0], "string")
        if parts.path == "/product":
            return self.handle_value(query.get("id", [""])[0], "number")
        if parts.path == "/search":   # safe: the value is only echoed back
            return self.reply(200, {"you_searched_for": query.get("q", [""])[0], "results": []})
        self.reply(404, {})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        self.handle_value(body.get("category", ""), "string")


def make_server():
    return ThreadingHTTPServer(("127.0.0.1", 0), Handler)
