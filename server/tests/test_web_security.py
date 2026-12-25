"""Protecciones del panel web: origen (CSRF), cabeceras, MFA de un solo uso,
limite de intentos por IP, API keys con hash y arranque con HTTPS."""

import asyncio
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pyotp

from app.core import security
from app.serve import tls_files, uvicorn_options
from app.services import auth, host_keys, login_throttle
from tests.helpers import override


def scope(method="POST", host="panel.example.org", origin=None, referer=None, path="/api/v1/config"):
    headers = [(b"host", host.encode())]
    if origin is not None:
        headers.append((b"origin", origin.encode()))
    if referer is not None:
        headers.append((b"referer", referer.encode()))
    return {"type": "http", "method": method, "path": path, "headers": headers, "scheme": "https"}


class SameOriginTests(unittest.TestCase):
    def test_same_site_origin_passes(self):
        self.assertTrue(security.same_origin(scope(origin="https://panel.example.org")))
        self.assertTrue(security.same_origin(scope(host="10.0.0.5:8000", origin="https://10.0.0.5:8000")))

    def test_other_site_is_rejected(self):
        self.assertFalse(security.same_origin(scope(origin="https://evil.example")))
        self.assertFalse(security.same_origin(scope(origin="https://panel.example.org.evil.example")))
        # Mismo nombre, otro puerto: otro origen.
        self.assertFalse(security.same_origin(scope(host="10.0.0.5:8000", origin="https://10.0.0.5:9000")))
        self.assertFalse(security.same_origin(scope(origin="null")))

    def test_referer_is_used_without_origin(self):
        self.assertTrue(security.same_origin(scope(referer="https://panel.example.org/settings")))
        self.assertFalse(security.same_origin(scope(referer="https://evil.example/x")))

    def test_agents_and_scripts_without_headers_pass(self):
        self.assertTrue(security.same_origin(scope()))


class MiddlewareTests(unittest.TestCase):
    def run_app(self, sc, content_type=b"text/html; charset=utf-8"):
        sent = []

        async def app(scope_, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", content_type)]})
            await send({"type": "http.response.body", "body": b"ok"})

        async def send(message):
            sent.append(message)

        async def receive():
            return {"type": "http.request"}

        asyncio.run(security.SecurityMiddleware(app)(sc, receive, send))
        start = sent[0]
        return start["status"], {k.decode().lower(): v.decode() for k, v in start["headers"]}, sc

    def test_templates_use_the_nonce(self):
        from app.api.dashboard import csp_nonce
        self.assertEqual(csp_nonce(SimpleNamespace(state=SimpleNamespace(csp_nonce="abc"))), "abc")
        self.assertEqual(csp_nonce(None), "")
        import glob
        for path in glob.glob("app/templates/*.html"):
            text = open(path, encoding="utf-8").read()
            self.assertNotIn("<script>", text, path)
            self.assertNotIn("<script src=", text, path)

    def test_cross_site_post_gets_403(self):
        status, _, _ = self.run_app(scope(origin="https://evil.example"))
        self.assertEqual(status, 403)

    def test_html_gets_csp_with_the_page_nonce(self):
        status, headers, sc = self.run_app(scope(method="GET", path="/settings"))
        self.assertEqual(status, 200)
        nonce = sc["state"]["csp_nonce"]
        self.assertIn(f"'nonce-{nonce}'", headers["content-security-policy"])
        self.assertIn("frame-ancestors 'none'", headers["content-security-policy"])
        self.assertNotIn("'unsafe-inline' https://cdn", headers["content-security-policy"].split("script-src")[1].split(";")[0])
        self.assertEqual(headers["x-frame-options"], "DENY")
        self.assertEqual(headers["x-content-type-options"], "nosniff")
        self.assertEqual(headers["cache-control"], "no-store")
        self.assertIn("strict-transport-security", headers)

    def test_no_hsts_over_http_and_static_is_cacheable(self):
        sc = scope(method="GET", path="/static/css/app.css")
        sc["scheme"] = "http"
        _, headers, _ = self.run_app(sc, content_type=b"text/css")
        self.assertNotIn("strict-transport-security", headers)
        self.assertNotIn("cache-control", headers)
        self.assertNotIn("content-security-policy", headers)

    def test_each_request_gets_a_new_nonce(self):
        a = self.run_app(scope(method="GET", path="/"))[2]["state"]["csp_nonce"]
        b = self.run_app(scope(method="GET", path="/"))[2]["state"]["csp_nonce"]
        self.assertNotEqual(a, b)


class TotpTests(unittest.TestCase):
    def setUp(self):
        self.secret = pyotp.random_base32()
        self.totp = pyotp.TOTP(self.secret)

    def test_step_accepts_neighbours_only(self):
        now = 1_800_000_000
        step = now // 30
        self.assertEqual(auth.totp_step(self.secret, self.totp.at(now), now), step)
        self.assertEqual(auth.totp_step(self.secret, self.totp.at(now - 30), now), step - 1)
        self.assertEqual(auth.totp_step(self.secret, self.totp.at(now + 30), now), step + 1)
        self.assertIsNone(auth.totp_step(self.secret, self.totp.at(now - 90), now))
        self.assertIsNone(auth.totp_step(self.secret, "abc123", now))
        self.assertIsNone(auth.totp_step(self.secret, "", now))

    def test_code_with_spaces(self):
        now = 1_800_000_000
        code = self.totp.at(now)
        self.assertIsNotNone(auth.totp_step(self.secret, f" {code[:3]} {code[3:]} ", now))

    def test_check_totp_rejects_a_reused_code(self):
        user = SimpleNamespace(id="u1", mfa_secret=self.secret, mfa_last_step=None)
        rows = {"n": 1}

        class FakeDb:
            async def execute(self, stmt):
                # Primera vez: el UPDATE condicional toca la fila; despues ya no.
                result = SimpleNamespace(rowcount=rows["n"])
                rows["n"] = 0
                return result

            async def commit(self):
                pass

        code = self.totp.now()
        self.assertTrue(asyncio.run(auth.check_totp(FakeDb(), user, code)))
        self.assertIsNotNone(user.mfa_last_step)
        self.assertFalse(asyncio.run(auth.check_totp(FakeDb(), user, code)))

    def test_session_token_carries_the_epoch(self):
        token = auth.issue_session_token("u1", "admin", 3)
        self.assertEqual(auth.read_session_token(token)["e"], 3)
        user = SimpleNamespace(session_epoch=3)
        auth.close_sessions(user)
        self.assertEqual(user.session_epoch, 4)


class LoginThrottleTests(unittest.TestCase):
    def setUp(self):
        login_throttle.reset()

    def request(self, peer, cf=None):
        headers = {"cf-connecting-ip": cf} if cf else {}
        return SimpleNamespace(client=SimpleNamespace(host=peer), headers=headers)

    def test_blocks_after_max_failures_per_ip(self):
        req = self.request("203.0.113.9")
        for _ in range(login_throttle.MAX_FAILURES):
            login_throttle.check(req)
            login_throttle.failure(req)
        with self.assertRaises(Exception) as ctx:
            login_throttle.check(req)
        self.assertEqual(ctx.exception.status_code, 429)
        # Otra IP no se ve afectada.
        login_throttle.check(self.request("203.0.113.10"))

    def test_window_expires(self):
        req = self.request("203.0.113.9")
        with mock.patch("app.services.login_throttle.time.monotonic", return_value=1000.0):
            for _ in range(login_throttle.MAX_FAILURES):
                login_throttle.failure(req)
        with mock.patch("app.services.login_throttle.time.monotonic", return_value=1000.0 + login_throttle.WINDOW + 1):
            login_throttle.check(req)

    def test_cloudflare_header_only_from_private_peer(self):
        self.assertEqual(login_throttle.client_ip(self.request("172.18.0.5", "198.51.100.7")), "198.51.100.7")
        # Desde internet, la cabecera se puede inventar: se ignora.
        self.assertEqual(login_throttle.client_ip(self.request("8.8.8.8", "198.51.100.7")), "8.8.8.8")
        self.assertEqual(login_throttle.client_ip(self.request("172.18.0.5", "no-es-ip")), "172.18.0.5")


class HostKeyTests(unittest.TestCase):
    def test_new_key_and_hash(self):
        key, digest = host_keys.new_key()
        self.assertRegex(key, r"^[0-9a-f]{48}$")
        self.assertRegex(digest, host_keys.HASHED)
        self.assertEqual(host_keys.hash_key(key), digest)
        self.assertNotEqual(key, digest)


class ServeTests(unittest.TestCase):
    def test_options(self):
        opts = uvicorn_options()
        self.assertEqual(opts["port"], 8000)
        self.assertFalse(opts["server_header"])

    def test_http_when_tls_is_off(self):
        with override(server_tls=False):
            self.assertIsNone(tls_files())

    def test_tls_needs_the_certificate(self):
        with override(server_tls=True, tls_cert_file="/no/existe.crt", tls_key_file="/no/existe.key"):
            with self.assertRaises(SystemExit) as ctx:
                tls_files()
        self.assertIn("tls_cert.sh", str(ctx.exception))

    def test_tls_with_certificate(self):
        with tempfile.TemporaryDirectory() as d:
            cert, key = os.path.join(d, "tls.crt"), os.path.join(d, "tls.key")
            for p in (cert, key):
                open(p, "w").close()
            with override(server_tls=True, tls_cert_file=cert, tls_key_file=key):
                self.assertEqual(tls_files(), (cert, key))

    def test_dual_listener_serves_plain_http(self):
        # El camino sin TLS del puerto doble: el primer byte no es 0x16 y la
        # conexion va a uvicorn tal cual, con la IP real del cliente. (El
        # camino con TLS se prueba en la instalacion completa.)
        import http.client
        import socket as socketlib
        import ssl as ssllib
        import threading

        import uvicorn

        from app.serve import DualServer

        seen = {}

        async def app(scope, receive, send):
            if scope["type"] != "http":
                return
            seen["scheme"], seen["client"] = scope["scheme"], scope["client"][0]
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-length", b"2")]})
            await send({"type": "http.response.body", "body": b"ok"})

        with socketlib.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        server = DualServer(uvicorn.Config(app, host="127.0.0.1", port=port, lifespan="off", log_level="warning"),
                            ssllib.SSLContext(ssllib.PROTOCOL_TLS_SERVER))
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        try:
            for _ in range(100):
                if server.started:
                    break
                threading.Event().wait(0.05)
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/")
            resp = conn.getresponse()
            self.assertEqual((resp.status, resp.read()), (200, b"ok"))
            conn.close()
        finally:
            server.should_exit = True
            thread.join(10)
        self.assertEqual(seen, {"scheme": "http", "client": "127.0.0.1"})


class HttpsRedirectTests(unittest.TestCase):
    def scope(self, headers=(), path="/settings", scheme="http"):
        hs = [(b"host", b"10.0.0.5:8000"), *[(k.encode(), v.encode()) for k, v in headers]]
        return {"type": "http", "method": "GET", "path": path, "raw_path": path.encode(), "query_string": b"a=1",
                "headers": hs, "scheme": scheme}

    def test_browsers_go_to_https(self):
        with override(server_tls=True):
            self.assertTrue(security.needs_https_redirect(self.scope()))
            sent = []

            async def send(m):
                sent.append(m)
            asyncio.run(security._redirect_to_https(self.scope(), send))
        self.assertEqual(sent[0]["status"], 308)
        self.assertIn((b"location", b"https://10.0.0.5:8000/settings?a=1"), sent[0]["headers"])

    def test_agents_mcp_ca_and_proxies_stay_on_http(self):
        with override(server_tls=True):
            for scope in (self.scope([("x-api-key", "k")]), self.scope([("x-audit-token", "t")]),
                          self.scope(path="/ca.crt"), self.scope([("x-forwarded-proto", "https")]),
                          self.scope([("cf-visitor", '{"scheme":"https"}')]), self.scope(scheme="https")):
                self.assertFalse(security.needs_https_redirect(scope), scope["headers"])

    def test_no_redirect_without_tls(self):
        with override(server_tls=False):
            self.assertFalse(security.needs_https_redirect(self.scope()))


class HostRequestTests(unittest.TestCase):
    def test_request_and_status(self):
        from app.services import host_requests
        with tempfile.TemporaryDirectory() as d, mock.patch.object(host_requests, "REQUESTS_DIR", Path(d)):
            self.assertEqual(host_requests.https_state(), {"pending": False, "watcher": False, "status": None})
            Path(d, "watcher").write_text("x")
            host_requests.request_https()
            Path(d, "https.status").write_text('{"state": "running", "message": "Creando el certificado", "at": "t"}')
            state = host_requests.https_state()
        self.assertTrue(state["pending"] and state["watcher"])
        self.assertEqual(state["status"]["state"], "running")


if __name__ == "__main__":
    unittest.main()
