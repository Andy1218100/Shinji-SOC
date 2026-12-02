"""Lista blanca de IPs y la IP publica del panel (services/allowlist.py)."""

import asyncio
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace

from app.models.security import AllowedIP
from app.services import allowlist
from tests.helpers import override

NOW = datetime(2026, 12, 2, 18, 0, tzinfo=timezone.utc)


class NormalizeTests(unittest.TestCase):
    def test_canonical_form(self):
        self.assertEqual(allowlist.normalize(" 203.0.113.10 "), "203.0.113.10")
        self.assertEqual(allowlist.normalize("198.51.100.7/24"), "198.51.100.0/24")
        self.assertEqual(allowlist.normalize("203.0.113.10/32"), "203.0.113.10")
        self.assertEqual(allowlist.normalize("2001:DB8::1"), "2001:db8::1")

    def test_rejects_garbage_and_huge_ranges(self):
        for bad in ("", "mi-casa", "203.0.113.300", "0.0.0.0/0", "10.0.0.0/7", "2001::/16"):
            with self.assertRaises(ValueError, msg=bad):
                allowlist.normalize(bad)
        self.assertEqual(allowlist.normalize("10.0.0.0/8"), "10.0.0.0/8")

    def test_contains(self):
        nets = allowlist.parse_networks(["198.51.100.0/24", "basura", "2001:db8::1"])
        self.assertTrue(allowlist.contains(nets, "198.51.100.200"))
        self.assertTrue(allowlist.contains(nets, "::ffff:198.51.100.9"))  # IPv4 mapeada
        self.assertFalse(allowlist.contains(nets, "198.51.101.1"))
        self.assertFalse(allowlist.contains(nets, "local:x"))


class _Resp:
    def __init__(self, text, status=200):
        self.text, self.status_code = text, status

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


class FakeClient:
    def __init__(self, answers):
        self.answers = answers  # url -> texto o excepcion
        self.calls = []

    async def get(self, url, timeout=None):
        self.calls.append(url)
        answer = self.answers.get(url, RuntimeError("sin red"))
        if isinstance(answer, Exception):
            raise answer
        return _Resp(answer)


class _Result:
    def __init__(self, rows):
        self.rows = rows

    def scalars(self):
        return self

    def all(self):
        return self.rows

    def first(self):
        return self.rows[0] if self.rows else None


class FakeSession:
    """execute(): primero las entradas de la IP publica, despues la entrada
    manual con la misma IP (si hay), despues los bloqueos activos."""

    def __init__(self, public_rows=(), manual=None, blocked=()):
        self.results = [list(public_rows), [manual] if manual else [], list(blocked)]
        self.added, self.deleted = [], []
        self.commits = 0

    async def execute(self, _stmt):
        return _Result(self.results.pop(0) if self.results else [])

    def add(self, obj):
        self.added.append(obj)

    async def delete(self, obj):
        self.deleted.append(obj)

    async def commit(self):
        self.commits += 1


IPIFY = "https://api.ipify.org"
ICAN = "https://ipv4.icanhazip.com"


def refresh(session, answers, enabled=True):
    with override(allowlist_public_ip=enabled):
        return asyncio.run(allowlist.refresh_public_ip(session, FakeClient(answers), now=NOW))


class PublicIpTests(unittest.TestCase):
    def test_first_check_adds_the_panel_ip(self):
        session = FakeSession()
        self.assertEqual(refresh(session, {IPIFY: "190.100.20.30\n"}), "190.100.20.30")
        entries = [a for a in session.added if isinstance(a, AllowedIP)]
        self.assertEqual(len(entries), 1)
        self.assertEqual((entries[0].network, entries[0].source), ("190.100.20.30", "panel_publico"))
        self.assertIn("api.ipify.org", entries[0].note)
        self.assertEqual(allowlist.state["ip"], "190.100.20.30")

    def test_falls_back_to_the_next_service(self):
        session = FakeSession()
        self.assertEqual(refresh(session, {IPIFY: RuntimeError("timeout"), ICAN: "190.100.20.31"}), "190.100.20.31")

    def test_changed_ip_replaces_the_old_one(self):
        old = SimpleNamespace(network="190.100.20.30", source="panel_publico", note="", updated_at=None)
        session = FakeSession(public_rows=[old])
        refresh(session, {IPIFY: "190.100.99.1"})
        self.assertEqual(session.deleted, [old])
        self.assertEqual([a.network for a in session.added if isinstance(a, AllowedIP)], ["190.100.99.1"])

    def test_same_ip_only_updates_the_check_time(self):
        old = SimpleNamespace(network="190.100.20.30", source="panel_publico", note="", updated_at=None)
        session = FakeSession(public_rows=[old])
        refresh(session, {IPIFY: "190.100.20.30"})
        self.assertEqual((session.deleted, [a for a in session.added if isinstance(a, AllowedIP)]), ([], []))
        self.assertEqual(old.updated_at, NOW)

    def test_failure_keeps_the_last_known_ip(self):
        old = SimpleNamespace(network="190.100.20.30", source="panel_publico", note="", updated_at=None)
        session = FakeSession(public_rows=[old])
        self.assertIsNone(refresh(session, {}))
        self.assertEqual(session.deleted, [])
        self.assertIn("api.ipify.org", allowlist.state["error"])

    def test_private_answer_is_not_trusted(self):
        session = FakeSession()
        self.assertIsNone(refresh(session, {IPIFY: "192.168.1.1", ICAN: "<html>error</html>"}))
        self.assertEqual(session.added, [])

    def test_turning_it_off_removes_the_entry(self):
        old = SimpleNamespace(network="190.100.20.30", source="panel_publico")
        session = FakeSession(public_rows=[old])
        self.assertIsNone(refresh(session, {IPIFY: "190.100.20.30"}, enabled=False))
        self.assertEqual(session.deleted, [old])

    def test_unblocks_the_panel_ip_if_it_was_blocked(self):
        blocked = SimpleNamespace(host_id="h1", ip="190.100.20.30", unblocked_at=None)
        session = FakeSession(blocked=[blocked])
        refresh(session, {IPIFY: "190.100.20.30"})
        unblock = [a for a in session.added if getattr(a, "action", None) == "unblock_ip"]
        self.assertEqual(len(unblock), 1)
        self.assertEqual(unblock[0].payload["reason"], "lista blanca")
        self.assertIsNotNone(blocked.unblocked_at)


if __name__ == "__main__":
    unittest.main()
