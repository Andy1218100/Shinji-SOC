"""Bloqueos con duracion, escalado y bloqueo automatico (services/blocking.py)."""

import asyncio
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest import mock

from app.services import allowlist, app_settings, blocking
from app.services.ids import build_event_prompt
from tests.helpers import host, override

NOW = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)
PUBLIC_IP = "45.155.205.10"


def event(kind="ssh_brute_force", severity="critical", detail=None, ip=PUBLIC_IP, action="block_ip", status="open"):
    return SimpleNamespace(id="e1", kind=kind, severity=severity, detail=detail or {}, source_ip=ip,
                           suggested_action=action, status=status, decided_by=None, decided_at=None)


class _Result:
    def __init__(self, rows):
        self.rows = rows

    def scalars(self):
        return self

    def all(self):
        return self.rows


class FakeSession:
    def __init__(self, rows=None, objects=None):
        self.rows = rows or []
        self.objects = objects or {}
        self.added = []
        self.commits = 0

    async def execute(self, _stmt):
        return _Result(self.rows)

    async def get(self, _model, key):
        return self.objects.get(key)

    def add(self, obj):
        self.added.append(obj)

    async def commit(self):
        self.commits += 1


class LadderTests(unittest.TestCase):
    def test_each_block_goes_one_step_up_to_a_week(self):
        self.assertEqual([blocking.step(n) for n in range(9)],
                         ["5m", "30m", "1h", "6h", "24h", "3d", "7d", "7d", "7d"])
        self.assertEqual(blocking.MAX_SECONDS, 7 * 24 * 3600)

    def test_automatic_block_never_passes_the_setting(self):
        with override(auto_block_max="5m"):
            self.assertEqual({blocking.auto_step(n) for n in range(8)}, {"5m"})
        with override(auto_block_max="1h"):
            self.assertEqual([blocking.auto_step(n) for n in range(5)], ["5m", "30m", "1h", "1h", "1h"])
        with override(auto_block_max="algo-raro"):
            self.assertEqual(blocking.auto_step(4), "5m")

    def test_labels(self):
        self.assertEqual(blocking.label("5m"), "5 min")
        self.assertEqual(blocking.label("7d"), "1 semana")
        self.assertEqual(blocking.label(3600), "1 hora")
        self.assertEqual(blocking.ordinal(1), "1er")
        self.assertEqual(blocking.ordinal(2), "2o")


class AutoReasonTests(unittest.TestCase):
    def test_clear_attacks(self):
        self.assertIn("fuerza bruta", blocking.auto_reason(event(detail={"failures": 6, "window_seconds": 600})))
        self.assertIn("peticiones", blocking.auto_reason(event("brute_force", detail={"requests_in_window": 80})))
        self.assertIn("/setup/", blocking.auto_reason(event("protected_path", detail={"path": "/setup/"})))
        self.assertIsNotNone(blocking.auto_reason(event("pve_brute_force", severity="warning")))

    def test_successful_logins_are_never_automatic(self):
        for kind in ("login_after_failures", "correlated_login"):
            self.assertIsNone(blocking.auto_reason(event(kind, detail={"lista_de_amenazas": "SBL1"})))

    def test_proxies_and_closed_events(self):
        self.assertIsNone(blocking.auto_reason(event(detail={"detras_de_proxy": True})))
        self.assertIsNone(blocking.auto_reason(event(action=None, detail={"ip_de_proxy": True})))
        self.assertIsNone(blocking.auto_reason(event(status="approved")))
        self.assertIsNone(blocking.auto_reason(event("process_anomaly", action="kill_process")))

    def test_scan_needs_several_scanner_paths(self):
        self.assertIsNone(blocking.auto_reason(event("path_scan", "warning", {"path": "/wp-login.php"})))
        self.assertIsNone(blocking.auto_reason(event("path_scan", "warning", {"rutas_sospechosas": ["/.env", "/.git"]})))
        self.assertIn("3 rutas", blocking.auto_reason(
            event("path_scan", "warning", {"rutas_sospechosas": ["/.env", "/.git/config", "/wp-login.php"]})))
        # 404 en cantidad puede ser un enlace roto: lo decide el admin.
        self.assertIsNone(blocking.auto_reason(event("path_scan", "warning", {"not_found_in_window": 40})))

    def test_waf_needs_critical_and_more_than_one_route_or_type(self):
        one_route = {"hits": 9, "attack_types": ["sqli"], "samples": [{"uri": "/buscar?q=1"}, {"uri": "/buscar?q=2"}]}
        self.assertIsNone(blocking.auto_reason(event("waf_attack", detail=one_route)))
        two_routes = dict(one_route, samples=[{"uri": "/buscar?q=1"}, {"uri": "/login.php?u=1"}])
        self.assertIn("sqli", blocking.auto_reason(event("waf_attack", detail=two_routes)))
        two_types = dict(one_route, attack_types=["lfi", "sqli"])
        self.assertIsNotNone(blocking.auto_reason(event("waf_attack", detail=two_types)))
        self.assertIsNone(blocking.auto_reason(event("waf_attack", "warning", two_routes)))
        self.assertIsNone(blocking.auto_reason(event("waf_attack", detail=dict(two_routes, hits=2))))

    def test_threat_list_ip(self):
        self.assertIn("lista", blocking.auto_reason(event("path_scan", "warning", {"lista_de_amenazas": "SBL1"})))


class ExcludedTests(unittest.TestCase):
    def test_private_only_when_allowed(self):
        with override(auto_block_private=False):
            self.assertIn("privada", blocking.excluded("192.168.1.50"))
            self.assertIsNone(blocking.excluded(PUBLIC_IP))
        with override(auto_block_private=True):
            self.assertIsNone(blocking.excluded("192.168.1.50"))
            self.assertEqual(blocking.excluded("127.0.0.1"), "IP local")

    def test_allowlist_and_garbage(self):
        nets = allowlist.parse_networks(["45.155.205.0/24", "2001:db8::1"])
        with override(auto_block_private=True):
            self.assertIn("lista blanca", blocking.excluded(PUBLIC_IP, nets))
            self.assertIn("lista blanca", blocking.excluded("2001:db8::1", nets))
            self.assertIsNone(blocking.excluded("45.155.206.1", nets))
        self.assertEqual(blocking.excluded("local:sudo_failure/x"), "no es una IP")

    def test_settings(self):
        choice = next(f for f in app_settings.CATALOG if f.key == "AUTO_BLOCK_MAX")
        self.assertEqual(choice.choices, blocking.KEYS)
        hours = next(f for f in app_settings.CATALOG if f.key == "PUBLIC_IP_REFRESH_HOURS")
        self.assertEqual(app_settings.parse(hours, "6"), 6)
        with self.assertRaises(ValueError):
            app_settings.parse(hours, "0")
        self.assertNotIn("AUTO_BLOCK_EXCLUDE", app_settings.BY_KEY)


def run_auto(ev, previous=0, active=None, pending=False, allowed=(), **settings):
    session = FakeSession()
    values = dict(auto_block_enabled=True, auto_block_max="5m", auto_block_private=False)
    values.update(settings)
    with override(**values), \
            mock.patch.object(allowlist, "networks", mock.AsyncMock(return_value=allowlist.parse_networks(allowed))), \
            mock.patch.object(blocking, "active_block", mock.AsyncMock(return_value=active)), \
            mock.patch.object(blocking, "pending_block", mock.AsyncMock(return_value=pending)), \
            mock.patch.object(blocking, "previous_blocks", mock.AsyncMock(return_value=previous)):
        text = asyncio.run(blocking.auto_block(session, host(), ev))
    return session, text


class AutoBlockTests(unittest.TestCase):
    def test_first_offense_is_five_minutes(self):
        ev = event(detail={"failures": 6, "window_seconds": 600})
        session, text = run_auto(ev)
        self.assertTrue(text.startswith("5 min (1er bloqueo"))
        (cmd,) = session.added
        self.assertEqual((cmd.action, cmd.payload["ip"], cmd.payload["duration"], cmd.payload["auto"]),
                         ("block_ip", PUBLIC_IP, "5m", True))
        self.assertEqual((ev.status, ev.decided_by), ("approved", "automatico"))
        self.assertIn("bloqueo_automatico", ev.detail)
        self.assertNotIn("bloqueo_sugerido", ev.detail)

    def test_repeat_offender_stays_at_the_cap_and_suggests_more(self):
        ev = event(detail={"failures": 6})
        session, text = run_auto(ev, previous=2)
        self.assertEqual(session.added[0].payload["duration"], "5m")
        self.assertIn("3er bloqueo", text)
        self.assertEqual(ev.detail["bloqueo_sugerido"], "1 hora")

    def test_escalates_alone_only_if_the_admin_allowed_it(self):
        session, _ = run_auto(event(), previous=2, auto_block_max="24h")
        self.assertEqual(session.added[0].payload["duration"], "1h")

    def test_nothing_when_off_excluded_or_already_blocked(self):
        cases = [
            dict(auto_block_enabled=False),
            dict(ev=event(ip="192.168.1.50")),
            dict(allowed=[PUBLIC_IP]),
            dict(active=SimpleNamespace()),
            dict(pending=True),
            dict(ev=event("login_after_failures")),
        ]
        for case in cases:
            ev = case.pop("ev", event())
            session, text = run_auto(ev, **case)
            self.assertIsNone(text, case)
            self.assertEqual(session.added, [], case)
            self.assertEqual(ev.status, "open", case)


class ExpiryTests(unittest.TestCase):
    def test_extend_runs_from_now_and_caps_at_a_week(self):
        b = SimpleNamespace(blocked_at=NOW - timedelta(days=6, hours=20), expires_at=NOW + timedelta(minutes=2))
        until = blocking.extend(b, "24h", NOW)
        self.assertEqual(until, b.blocked_at + timedelta(days=7))
        fresh = SimpleNamespace(blocked_at=NOW, expires_at=NOW + timedelta(hours=6))
        self.assertEqual(blocking.extend(fresh, "30m", NOW), NOW + timedelta(hours=6))  # nunca acorta
        self.assertEqual(blocking.extend(fresh, "24h", NOW), NOW + timedelta(hours=24))

    def test_expired_blocks_send_unblock(self):
        expired = SimpleNamespace(host_id="h1", ip="1.2.3.4", blocked_at=NOW - timedelta(minutes=6),
                                  expires_at=NOW - timedelta(seconds=30), unblocked_at=None)
        running = SimpleNamespace(host_id="h1", ip="5.6.7.8", blocked_at=NOW - timedelta(minutes=1),
                                  expires_at=NOW + timedelta(minutes=4), unblocked_at=None)
        legacy = SimpleNamespace(host_id="h1", ip="9.9.9.9", blocked_at=NOW - timedelta(hours=2),
                                 expires_at=None, unblocked_at=None)
        session = FakeSession(rows=[expired, running, legacy])
        sent = asyncio.run(blocking.expire_once(session, NOW))
        self.assertEqual(sent, 1)
        (cmd,) = session.added
        self.assertEqual((cmd.action, cmd.payload["ip"]), ("unblock_ip", "1.2.3.4"))
        self.assertEqual(expired.unblocked_at, NOW)
        self.assertIsNone(running.unblocked_at)
        # Anterior a la duracion: fail2ban ya la solto a la hora, sin comando.
        self.assertEqual(legacy.unblocked_at, legacy.blocked_at + timedelta(hours=1))


class BlockDoneTests(unittest.TestCase):
    def test_new_block_gets_its_expiry(self):
        cmd = SimpleNamespace(payload={"ip": PUBLIC_IP, "duration": "30m", "auto": False, "by": "andy"},
                              security_event_id="e1")
        session = FakeSession(objects={"e1": event()})
        with mock.patch.object(blocking, "active_block", mock.AsyncMock(return_value=None)):
            asyncio.run(blocking.on_block_done(session, host(), cmd))
        (row,) = session.added
        self.assertEqual(row.expires_at - row.blocked_at, timedelta(minutes=30))
        self.assertEqual((row.auto, row.decided_by), (False, "andy"))
        self.assertEqual(row.reason, "Fuerza bruta por SSH")

    def test_block_over_an_active_one_extends_it(self):
        active = SimpleNamespace(blocked_at=datetime.now(timezone.utc), expires_at=datetime.now(timezone.utc))
        cmd = SimpleNamespace(payload={"ip": PUBLIC_IP, "duration": "1h", "auto": True}, security_event_id=None)
        session = FakeSession()
        with mock.patch.object(blocking, "active_block", mock.AsyncMock(return_value=active)):
            asyncio.run(blocking.on_block_done(session, host(), cmd))
        self.assertEqual(session.added, [])
        self.assertGreater(active.expires_at - active.blocked_at, timedelta(minutes=59))


class PromptTests(unittest.TestCase):
    def test_prompt_knows_it_was_already_blocked(self):
        prompt = build_event_prompt(host(), "ssh_brute_force", PUBLIC_IP,
                                    {"failures": 6, "window_seconds": 600, "bloqueo_automatico": "5 min (1er bloqueo)"},
                                    "block_ip")
        self.assertIn("ya bloqueo", prompt)
        self.assertNotIn("La unica accion disponible", prompt)


if __name__ == "__main__":
    unittest.main()
