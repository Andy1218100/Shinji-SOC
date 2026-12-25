"""Rutas protegidas, eventos del sistema (sudo, su, cuentas, grupos,
servicios) y correlacion entre fuentes."""

import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from app.schemas.logs import SystemEventIn
from app.services import ids, siem
from tests.helpers import host, override

NOW = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)


def entry(kind, user=None, target=None, detail=None):
    return SystemEventIn(ts=NOW, kind=kind, user=user, target=target, detail=detail)


class ProtectedPathTests(unittest.TestCase):
    def test_matches_by_segment_at_any_level(self):
        with override(protected_paths="/setup, phpinfo.php"):
            self.assertEqual(ids.protected_path_rule("/setup"), "/setup")
            self.assertEqual(ids.protected_path_rule("/setup/wizard.php?x=1"), "/setup")
            self.assertEqual(ids.protected_path_rule("/itop/SETUP/index.php"), "/setup")
            self.assertEqual(ids.protected_path_rule("/%73etup/"), "/setup")  # codificado
            self.assertEqual(ids.protected_path_rule("/phpinfo.php"), "/phpinfo.php")
            self.assertIsNone(ids.protected_path_rule("/setupfoo"))
            self.assertIsNone(ids.protected_path_rule("/mysetup/x"))
            self.assertIsNone(ids.protected_path_rule(None))

    def test_empty_setting_protects_nothing(self):
        with override(protected_paths=""):
            self.assertIsNone(ids.protected_path_rule("/setup"))

    def test_prompt_says_if_it_was_served(self):
        d = {"path": "/setup/wizard.php", "method": "GET", "status_code": 200, "rule": "/setup"}
        p = ids.build_event_prompt(host(), "protected_path", "203.0.113.9", d, "block_ip")
        self.assertIn("la pagina se sirvio", p)
        self.assertIn("rutas protegidas", p)
        p = ids.build_event_prompt(host(), "protected_path", "203.0.113.9", dict(d, status_code=403), "block_ip")
        self.assertIn("el servidor la rechazo", p)


class ClassifyTests(unittest.TestCase):
    def test_sudo(self):
        kind, sev, d = siem.classify(entry("sudo_failure", "alumno", "root", "3 incorrect password attempts"))
        self.assertEqual((kind, sev, d["sin_permiso"]), ("sudo_failure", "warning", False))
        _, sev, d = siem.classify(entry("sudo_failure", "intruso", "root", "user NOT in sudoers; comando /bin/sh"))
        self.assertEqual((sev, d["sin_permiso"]), ("critical", True))

    def test_accounts_and_groups(self):
        self.assertEqual(siem.classify(entry("user_created", "alumno", detail="UID 1000, shell /bin/bash"))[1], "warning")
        kind, sev, d = siem.classify(entry("user_created", "toor", detail="UID 0, shell /bin/bash"))
        self.assertEqual((sev, d["uid_0"]), ("critical", True))
        self.assertEqual(siem.classify(entry("group_added", "alumno", "sudo"))[:2], ("privilege_granted", "critical"))
        self.assertEqual(siem.classify(entry("group_added", "alumno", "docker"))[0], "privilege_granted")
        self.assertIsNone(siem.classify(entry("group_added", "alumno", "demo")))

    def test_source_keys(self):
        self.assertEqual(siem.source_for(entry("sudo_failure", "alumno")), "local:sudo_failure/alumno")
        self.assertEqual(siem.source_for(entry("service_failed", target="nginx.service")),
                         "local:service_failed/nginx.service")

    def test_schema_rejects_unknown_kind(self):
        with self.assertRaises(Exception):
            SystemEventIn(kind="rm_rf", user="x")


class PromptTests(unittest.TestCase):
    def test_system_prompts_have_no_ip_action(self):
        for kind, d in [
            ("sudo_failure", {"user": "intruso", "target": "root", "info": "user NOT in sudoers", "sin_permiso": True}),
            ("user_created", {"user": "toor", "info": "UID 0", "uid_0": True}),
            ("privilege_granted", {"user": "alumno", "target": "sudo"}),
            ("service_failed", {"target": "nginx.service", "info": "exit-code", "veces": 3}),
        ]:
            p = ids.build_event_prompt(host(), kind, f"local:{kind}/x", d, None)
            self.assertIn("No hay ninguna accion automatica", p, kind)
            self.assertNotIn("fail2ban", p, kind)
        p = ids.build_event_prompt(host(), "sudo_failure", "local:x", {"user": "intruso", "sin_permiso": True}, None)
        self.assertIn("no tiene permiso de sudo", p)
        p = ids.build_event_prompt(host(), "user_created", "local:x", {"user": "toor", "uid_0": True}, None)
        self.assertIn("UID 0", p)

    def test_correlation_prompts(self):
        history = {"peticiones_waf": 4, "rutas_de_escaner": 2, "eventos_web": ["protected_path", "waf_attack"], "horas": 24}
        text = siem.history_text(history)
        self.assertIn("4 peticiones detectadas por el WAF", text)
        self.assertIn("acceso a una ruta protegida", text)
        p = ids.build_event_prompt(host(), "correlated_login", "203.0.113.9",
                                   {"service": "ssh", "user": "root", "method": "password", "antes": text, "horas": 24},
                                   "block_ip")
        self.assertIn("ataco la web", p)
        self.assertIn("bloquear la IP 203.0.113.9", p)
        p = ids.build_event_prompt(host(), "privilege_granted", "local:x",
                                   {"user": "alumno", "target": "sudo", "correlacion": "3 min despues de un login"}, None)
        self.assertIn("Correlacion", p)


class _Result:
    def __init__(self, value):
        self.value = value

    def scalar_one_or_none(self):
        return self.value


class FakeSession:
    def __init__(self, results):
        self.results = list(results)
        self.commits = 0

    async def execute(self, _stmt):
        return _Result(self.results.pop(0) if self.results else None)

    async def commit(self):
        self.commits += 1


class ProcessTests(unittest.TestCase):
    def run_process(self, entries, results):
        import asyncio
        from unittest import mock

        created = []

        async def fake_create(session, h, kind, source, detail, severity="warning", suggested_action="block_ip"):
            created.append((kind, source, severity, detail, suggested_action))

        session = FakeSession(results)
        with mock.patch.object(ids, "create_event", fake_create), \
                mock.patch("app.services.event_bus.security_events_bus.publish", lambda *_: None):
            asyncio.run(siem.process_system_events(session, host(), entries))
        return session, created

    def test_repeated_sudo_counts_on_open_event(self):
        open_event = SimpleNamespace(id="e1", severity="warning", detail={"user": "alumno"})
        session, created = self.run_process(
            [entry("sudo_failure", "alumno", "root", "user NOT in sudoers")], [open_event])
        self.assertEqual(created, [])
        self.assertEqual(open_event.detail["veces"], 2)
        self.assertEqual(open_event.severity, "critical")

    def test_privilege_after_suspicious_login_is_correlated(self):
        login = SimpleNamespace(kind="login_after_failures", source_ip="203.0.113.9",
                                created_at=NOW - timedelta(minutes=7))
        _, created = self.run_process([entry("group_added", "alumno", "sudo")], [login])
        kind, source, severity, detail, action = created[0]
        self.assertEqual((kind, severity, action), ("privilege_granted", "critical", None))
        self.assertIn("7 min despues", detail["correlacion"])
        self.assertIn("203.0.113.9", detail["correlacion"])

    def test_plain_group_is_ignored(self):
        _, created = self.run_process([entry("group_added", "alumno", "demo")], [])
        self.assertEqual(created, [])


if __name__ == "__main__":
    unittest.main()


class KnownProcessRepeatTests(unittest.TestCase):
    """Un proceso conocido que abre puertos al azar deja un evento por dia."""

    class Session:
        def __init__(self, rows):
            self.rows, self.added, self.commits = rows, [], 0

        async def execute(self, _stmt):
            rows = self.rows
            return SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: rows))

        def add(self, obj):
            self.added.append(obj)

        async def commit(self):
            self.commits += 1

    RULE = SimpleNamespace(process="playitd", user="playit", unit="playit.service")

    def detail(self, port):
        return {"proto": "udp", "port": port, "process": "playitd", "user": "playit"}

    def test_repeat_updates_the_days_event(self):
        import asyncio
        prev = SimpleNamespace(detail={"process": "playitd", "user": "playit",
                                       "proceso_conocido": "playitd, cuenta playit, servicio playit.service"})
        session = self.Session([prev])
        out = asyncio.run(ids.create_event(session, host(), "new_listener", "local:udp/7488", self.detail(7488),
                                           known_rule=self.RULE))
        self.assertIs(out, prev)
        self.assertEqual(session.added, [])
        self.assertEqual(prev.detail["repeticiones"], 2)
        self.assertEqual(prev.detail["ultimo_origen"], "local:udp/7488")
        asyncio.run(ids.create_event(session, host(), "new_listener", "local:udp/9000", self.detail(9000),
                                     known_rule=self.RULE))
        self.assertEqual(prev.detail["repeticiones"], 3)

    def test_other_process_is_not_merged(self):
        import asyncio
        other = SimpleNamespace(detail={"process": "java", "user": "amp", "proceso_conocido": "java, cuenta amp"})
        found = asyncio.run(ids._recent_known_event(self.Session([other]), "h1", "new_listener",
                                                    dict(self.detail(1), proceso_conocido="playitd, cuenta playit")))
        self.assertIsNone(found)
