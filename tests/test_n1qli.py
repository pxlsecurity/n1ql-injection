import io
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.request
from contextlib import redirect_stderr, redirect_stdout

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import fake_app  # noqa: E402
from n1qli import cli, extract  # noqa: E402
from n1qli.target import Target, TargetError  # noqa: E402


SESSION = os.path.join(tempfile.mkdtemp(), "session.json")


def run(argv, session=None):
    """Run the command line. Tests use a throwaway session file unless they are about sessions."""
    out, err = io.StringIO(), io.StringIO()
    extra = ["--session", session] if session else ["--session", SESSION + ".unused"]
    if argv[0] == "detect" and not session:
        extra.append("--no-save")
    if argv[0] == "extract" and not session and "--fast" not in argv:
        extra.append("--blind")                      # these tests are about reading character by character
    argv = [a for a in argv if a != "--fast"]
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(argv[:1] + extra + argv[1:])
    return code, out.getvalue(), err.getvalue()


class Offline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = fake_app.make_server()
        cls.base = f"http://127.0.0.1:{cls.httpd.server_address[1]}"
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()

    def test_detects_blind_string_injection(self):
        code, out, err = run(["detect", "-u", self.base + "/products?category=INJECT", "--value", "laptops",
                              "--rate", "0", "--json"])
        report = json.loads(out)
        self.assertEqual(code, 0)
        self.assertTrue(report["vulnerable"])
        self.assertEqual(report["contexts"][0]["context"], "single-quoted string")
        self.assertIn("HTTP 500", " ".join(report["error_notes"]))

    def test_detects_number_injection_by_status(self):
        code, _, err = run(["detect", "-u", self.base + "/product?id=INJECT", "--value", "3", "--rate", "0"])
        self.assertEqual(code, 0)
        self.assertIn("HTTP status (200 when true, 404 when false)", err)

    def test_reflected_value_is_not_reported(self):
        code, _, err = run(["detect", "-u", self.base + "/search?q=INJECT", "--value", "laptops", "--rate", "0"])
        self.assertEqual(code, 1)
        self.assertIn("no injection found", err)

    def test_extracts_strings_numbers_and_unicode(self):
        base = ["-u", self.base + "/products?category=INJECT", "--value", "laptops", "--rate", "0"]
        for expression, threads in (("VERSION()", "1"), ('(SELECT RAW d FROM `shop` d USE KEYS "k1")[0]', "6"),
                                    ("(SELECT RAW COUNT(*) FROM `shop` d)[0]", "1")):
            code, out, err = run(["extract", "--expr", expression, "--threads", threads] + base)
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out), fake_app.VALUES[expression])

    def test_json_body_and_explicit_template(self):
        code, out, _ = run(["extract", "--expr", "VERSION()", "-u", self.base + "/products",
                            "-d", '{"category":"INJECT"}', "--value", "laptops", "--rate", "0",
                            "--template", "{v}' AND ({c}) AND '1'='1"])
        self.assertEqual((code, json.loads(out)), (0, "7.6.2-N1QL"))

    def test_detect_saves_a_session_for_short_commands(self):
        session = os.path.join(tempfile.mkdtemp(), "s.json")
        code, _, err = run(["detect", "-u", self.base + "/product?id=INJECT", "--value", "3", "--rate", "0",
                            "-H", "Authorization: Bearer abc"], session)
        self.assertEqual(code, 0)
        self.assertEqual(os.stat(session).st_mode & 0o777, 0o600)
        saved = json.load(open(session))
        self.assertEqual((saved["template"], saved["headers"]["Authorization"]), ("{v} AND ({c})", "Bearer abc"))
        code, out, err = run(["extract", "--expr", "VERSION()", "--rate", "0"], session)
        self.assertEqual((code, json.loads(out)), (0, "7.6.2-N1QL"))
        self.assertIn("using the saved session", err)
        self.assertIn("characters to read: about", err)
        self.assertEqual(run(["ask", "7=7", "--rate", "0"], session)[1].strip(), "true")
        code, _, err = run(["ask", "7=7", "--rate", "0"])                    # no session, no request
        self.assertEqual(code, 2)
        self.assertIn("run 'detect' first", err)

    def test_fast_reading_when_the_page_shows_results(self):
        session = os.path.join(tempfile.mkdtemp(), "s.json")
        code, _, err = run(["detect", "-u", self.base + "/products?category=INJECT", "--value", "laptops", "--rate", "0"],
                           session)
        self.assertIn("fast: the page shows query results", err)
        self.assertEqual(json.load(open(session))["reflect"]["field"], "name")
        expression = '(SELECT RAW d FROM `shop` d USE KEYS "k1")[0]'
        code, out, err = run(["extract", "--expr", expression, "--rate", "0"], session)
        self.assertEqual((code, json.loads(out)), (0, fake_app.VALUES[expression]))
        self.assertIn("done: 1 request (fast reading)", err)
        code, out, err = run(["extract", "--expr", expression, "--rate", "0", "--blind"], session)       # same answer, slow way
        self.assertEqual(json.loads(out), fake_app.VALUES[expression])
        self.assertNotIn("fast reading", err)
        code, _, err = run(["extract", "--expr", "MISSING", "--rate", "0"], session)
        self.assertEqual(code, 2)
        self.assertIn("returned nothing", err)

    def test_no_fast_reading_on_a_yes_no_page(self):
        session = os.path.join(tempfile.mkdtemp(), "s.json")
        code, _, err = run(["detect", "-u", self.base + "/product?id=INJECT", "--value", "3", "--rate", "0"], session)
        self.assertIn("one character at a time", err)
        self.assertIsNone(json.load(open(session))["reflect"])

    def test_ask_and_rejected_expression(self):
        base = ["-u", self.base + "/product?id=INJECT", "--value", "3", "--rate", "0"]
        self.assertEqual(run(["ask", "5=5"] + base)[1].strip(), "true")
        self.assertEqual(run(["ask", "5=6"] + base)[1].strip(), "false")
        code, _, err = run(["extract", "--expr", "NOT_A_FUNCTION()"] + base)
        self.assertEqual(code, 2)
        self.assertIn("matched neither TRUE nor FALSE", err)


class Units(unittest.TestCase):
    def test_marker_is_required(self):
        with self.assertRaises(TargetError):
            Target("http://x/a?b=1")

    def test_payload_encoding(self):
        payload = "a' AND (1=1) -- \"x\""
        _, url, _, _ = Target("http://x/a?b=INJECT").build(payload)
        self.assertEqual(url, "http://x/a?b=a%27%20AND%20%281%3D1%29%20--%20%22x%22")
        _, _, _, body = Target("http://x/a", data='{"b":"INJECT"}').build(payload)
        self.assertEqual(json.loads(body)["b"], payload)
        _, _, _, body = Target("http://x/a", data="b=INJECT&c=1").build(payload)
        self.assertTrue(body.startswith("b=a%27%20AND"))
        _, url, _, _ = Target("http://x/a?b=INJECT", raw=True).build("a b")
        self.assertEqual(url, "http://x/a?b=a b")

    def test_request_file(self):
        path = os.path.join(tempfile.mkdtemp(), "req.txt")
        with open(path, "w") as handle:
            handle.write("POST /api/find HTTP/1.1\r\nHost: shop.example\r\nContent-Type: application/json\r\n"
                         "Content-Length: 99\r\nCookie: s=1\r\n\r\n{\"q\":\"INJECT\"}")
        try:
            target = Target.from_request_file(path)
        finally:
            os.remove(path)
        method, url, headers, body = target.build("z")
        self.assertEqual((method, url, body), ("POST", "https://shop.example/api/find", '{"q":"z"}'))
        self.assertEqual(headers["Cookie"], "s=1")
        self.assertNotIn("Content-Length", headers)

    def test_keyspace_quoting(self):
        self.assertEqual(extract.ident("shop.inventory.products"), "`shop`.`inventory`.`products`")
        self.assertEqual(extract.ident("a`; DROP"), "`a; DROP`")


@unittest.skipUnless(os.environ.get("N1QLI_LAB"), "set N1QLI_LAB=http://127.0.0.1:8082 with the docker lab running")
class LiveLab(unittest.TestCase):
    """The same checks against real Couchbase (lab/docker-compose.yml)."""

    def setUp(self):
        self.base = os.environ["N1QLI_LAB"].rstrip("/")
        urllib.request.urlopen(self.base + "/health", timeout=5)

    def test_all_three_contexts(self):
        for args in (["-u", self.base + "/products?category=INJECT", "--value", "laptops"],
                     ["-u", self.base + "/product?id=INJECT", "--value", "3"],
                     ["-u", self.base + "/login", "-d", '{"username":"INJECT","password":"x"}', "--value", "maria"]):
            self.assertEqual(run(["detect", "--rate", "0"] + args)[0], 0, args)

    def test_reads_real_data(self):
        base = ["-u", self.base + "/products?category=INJECT", "--value", "laptops", "--rate", "0", "--threads", "8"]
        fast = run(["extract", "keys", "--keyspace", "shop", "--fast"] + base)
        self.assertIn("done: 1 request (fast reading)", fast[2])
        self.assertEqual(json.loads(fast[1]), json.loads(run(["extract", "keys", "--keyspace", "shop"] + base)[1]))
        self.assertEqual(json.loads(run(["extract", "buckets"] + base)[1]), ["shop"])
        self.assertEqual(json.loads(run(["extract", "count", "--keyspace", "shop"] + base)[1]), 7)
        self.assertIn("default:shop", json.loads(run(["extract", "keyspaces"] + base)[1]))
        doc = json.loads(run(["extract", "doc", "--keyspace", "shop", "--key", "apikey::payments"] + base)[1])
        self.assertEqual((doc["value"], doc["note"]), ("lab_sk_7f3a9c21d4e8", "Тестов ключ ✓"))
        users = json.loads(run(["extract", "docs", "--keyspace", "shop", "--where", "d.type = 'user'"] + base)[1])
        self.assertEqual(sorted(u["username"] for u in users), ["ivo", "maria"])
        self.assertRegex(json.loads(run(["extract", "version"] + base)[1])["server"], r"^\d+\.\d+\.\d+")


if __name__ == "__main__":
    unittest.main()


from n1qli import detect  # noqa: E402


class ConfirmWithFilteredChecks(unittest.TestCase):
    """One check that cannot run must not turn a N1QL injection into "another database" (report, 19 Dec 2026)."""

    class Oracle:
        def __init__(self, n1ql=True, blocked="{}"):
            self.n1ql, self.blocked = n1ql, blocked

        def ask(self, condition):
            from n1qli.oracle import OracleError
            if any(ch in condition for ch in self.blocked):
                raise OracleError("filtered")
            if not self.n1ql:
                raise OracleError("syntax error")      # a SQL database does not know MISSING or ARRAY_LENGTH
            return condition in detect.N1QL_TRUE

    def test_braces_filtered_still_confirms(self):
        oracle = self.Oracle()
        passed, wrong, unknown = detect.n1ql_checks(oracle)
        self.assertEqual(wrong, [])
        self.assertEqual(sorted(unknown), sorted(c for c in detect.N1QL_TRUE + detect.N1QL_FALSE if "{" in c))
        self.assertTrue(detect.confirm_n1ql(oracle))

    def test_other_database_is_not_confirmed(self):
        self.assertFalse(detect.confirm_n1ql(self.Oracle(n1ql=False, blocked="")))

    def test_wrong_answer_is_not_confirmed(self):
        class Lying(self.Oracle):
            def ask(self, condition):
                return True
        self.assertFalse(detect.confirm_n1ql(Lying()))
