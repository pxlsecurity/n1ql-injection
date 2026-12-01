#!/usr/bin/env python3
"""A deliberately vulnerable shop API on Couchbase, for trying n1qli. Run through docker compose, locally only.

Every endpoint builds its N1QL statement by joining strings, which is the bug.
  GET  /products?category=laptops   single-quoted string, errors hidden (blind)
  GET  /product?id=3                number, database errors shown
  POST /login  {"username","password"}  double-quoted string, JSON body
"""

import base64
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

QUERY_URL = os.environ.get("CB_QUERY_URL", "http://couchbase:8093/query/service")
AUTH = "Basic " + base64.b64encode(f"{os.environ.get('CB_USER', 'shopapp')}:"
                                   f"{os.environ.get('CB_PASS', 'lab-app-password')}".encode()).decode()


def n1ql(statement):
    req = urllib.request.Request(QUERY_URL, data=urllib.parse.urlencode({"statement": statement}).encode(),
                                 headers={"Authorization": AUTH})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.load(resp)
    except urllib.error.HTTPError as exc:
        return json.load(exc)


def ready():
    """True once the test documents are loaded."""
    try:
        result = n1ql("SELECT RAW COUNT(*) FROM `shop` s")
        return result.get("status") == "success" and result["results"][0] >= 7
    except Exception:
        return False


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

    def do_GET(self):
        parts = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(parts.query)
        if parts.path == "/health":
            ok = ready()
            return self.reply(200 if ok else 503, {"ready": ok})
        if parts.path == "/products":
            category = query.get("category", [""])[0]
            result = n1ql("SELECT s.name, s.price FROM `shop` s WHERE s.type = 'product' AND s.category = '"
                          + category + "' ORDER BY s.name")
            if result.get("status") != "success":
                return self.reply(500, {"error": "something went wrong"})
            return self.reply(200, {"products": result["results"]})
        if parts.path == "/product":
            result = n1ql("SELECT s.name, s.price, s.category FROM `shop` s WHERE s.type = 'product' AND s.id = "
                          + query.get("id", ["0"])[0])
            if result.get("status") != "success":
                return self.reply(500, {"error": result.get("errors")})
            if not result["results"]:
                return self.reply(404, {"error": "no such product"})
            return self.reply(200, result["results"][0])
        return self.reply(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/login":
            return self.reply(404, {"error": "not found"})
        try:
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
            username, password = str(body["username"]), str(body["password"])
        except Exception:
            return self.reply(400, {"error": "send JSON with username and password"})
        result = n1ql('SELECT s.username FROM `shop` s WHERE s.type = "user" AND s.username = "' + username
                      + '" AND s.pin = "' + password + '"')
        if result.get("status") == "success" and result["results"]:
            return self.reply(200, {"welcome": result["results"][0]["username"]})
        return self.reply(401, {"error": "wrong username or password"})


if __name__ == "__main__":
    for _ in range(150):
        if ready():
            break
        time.sleep(2)
    print("lab shop API ready on :8082 (vulnerable on purpose)", flush=True)
    ThreadingHTTPServer(("0.0.0.0", 8082), Handler).serve_forever()
