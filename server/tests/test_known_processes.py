"""Quien abrio un puerto, senales, reglas de procesos conocidos y el mapa."""

import asyncio
import unittest
from types import SimpleNamespace
from unittest import mock

from app.services import attack_map, ids, known_processes as kp
from tests.helpers import host, override

SYSTEMD_NGINX = {
    "proto": "tcp", "port": 8080, "address": "0.0.0.0", "user": "www-data", "process": "nginx", "pid": 10,
    "cmdline": "nginx: worker process",
    "context": {"unit": "nginx.service", "package": "nginx-core", "program": "/usr/sbin/nginx",
                "parents": [{"pid": 9, "name": "nginx"}, {"pid": 1, "name": "systemd"}]},
}
BIND_SHELL = {
    "proto": "tcp", "port": 4444, "address": "0.0.0.0", "user": "www-data", "process": "nc", "pid": 66,
    "cmdline": "nc -lvnp 4444 -e /bin/bash",
    "context": {"unit": "php8.2-fpm.service", "program": "nc",
                "parents": [{"pid": 50, "name": "sh"}, {"pid": 40, "name": "php-fpm8.2", "cmdline": "php-fpm: pool www"}]},
}
BY_HAND = {
    "proto": "tcp", "port": 9000, "address": "127.0.0.1", "user": "andy", "process": "python3", "pid": 77,
    "cmdline": "python3 -m http.server 9000",
    "context": {"session_user": "andy", "login_user": "andy", "program": "python3",
                "parents": [{"pid": 70, "name": "bash"}, {"pid": 60, "name": "sshd"}]},
}


def rule(**kw):
    base = dict(kind="new_listener", host_id=None, process="nginx", user=None, unit=None)
    base.update(kw)
    return SimpleNamespace(**base)


class SignalTests(unittest.TestCase):
    def test_systemd_service_is_legit(self):
        bad, good = kp.signals("new_listener", SYSTEMD_NGINX)
        self.assertEqual(bad, [])
        self.assertTrue(any("nginx.service" in g for g in good))
        self.assertTrue(any("nginx-core" in g for g in good))
        self.assertEqual(kp.severity("new_listener", SYSTEMD_NGINX), "warning")

    def test_bind_shell_is_critical(self):
        bad, good = kp.signals("new_listener", BIND_SHELL)
        self.assertTrue(any("shell" in b for b in bad))
        self.assertTrue(any("php-fpm" in b for b in bad))  # lanzado por el servidor web
        self.assertEqual(good, [])  # con senales de intrusion no se listan las buenas
        self.assertEqual(kp.severity("new_listener", BIND_SHELL), "critical")

    def test_temp_dir_is_bad(self):
        d = dict(SYSTEMD_NGINX, process="x", context={"program": "/dev/shm/.x", "unit": "cron.service"})
        bad, _ = kp.signals("new_listener", d)
        self.assertTrue(any("carpeta temporal" in b for b in bad))

    def test_who_text(self):
        self.assertIn("servicio de systemd nginx.service", kp.who_text(SYSTEMD_NGINX))
        who = kp.who_text(BY_HAND)
        self.assertIn("a mano desde una sesion", who)
        self.assertIn("andy", who)
        self.assertIn("sshd > bash > python3", who)
        self.assertIn("No se sabe", kp.who_text({"port": 1}))


class RuleTests(unittest.TestCase):
    def test_shells_and_interpreters(self):
        with self.assertRaises(ValueError):
            kp.check_rule("bash", True)
        with self.assertRaises(ValueError):
            kp.check_rule("node", False)  # interprete: hay que fijar el usuario
        kp.check_rule("node", True)
        kp.check_rule("java", False)

    def test_matching(self):
        self.assertTrue(kp.rule_matches(rule(), "h1", "new_listener", SYSTEMD_NGINX))
        self.assertTrue(kp.rule_matches(rule(host_id="h1", user="www-data", unit="nginx.service"), "h1",
                                        "new_listener", SYSTEMD_NGINX))
        self.assertFalse(kp.rule_matches(rule(host_id="h2"), "h1", "new_listener", SYSTEMD_NGINX))
        self.assertFalse(kp.rule_matches(rule(user="root"), "h1", "new_listener", SYSTEMD_NGINX))
        self.assertFalse(kp.rule_matches(rule(unit="apache2.service"), "h1", "new_listener", SYSTEMD_NGINX))
        self.assertFalse(kp.rule_matches(rule(kind="service_outbound"), "h1", "new_listener", SYSTEMD_NGINX))

    def test_process_name_fallback(self):
        self.assertEqual(kp.process_name({"cmdline": "/opt/amp/AMP_Linux --start"}), "AMP_Linux")


class PromptAndNoticeTests(unittest.TestCase):
    def test_listener_prompt_has_who_and_signals(self):
        d = dict(BIND_SHELL, quien=kp.who_text(BIND_SHELL),
                 senales=dict(zip(("intrusion", "legitimo"), kp.signals("new_listener", BIND_SHELL))))
        p = ids.build_event_prompt(host(), "new_listener", "local:tcp/4444", d, "kill_process")
        self.assertIn("Quien lo abrio", p)
        self.assertIn("Senales de intrusion", p)
        self.assertIn("terminar el proceso PID 66", p)

    def test_notice_carries_ai_and_hides_ips(self):
        notice = ("k", "warning", "titulo", "cuerpo")
        with override(notify_include_ips=False):
            _, _, _, body = ids.notice_with_summary(notice, "Conecta con 203.0.113.9, parece legitimo.")
        self.assertIn("Analisis de la IA", body)
        self.assertNotIn("203.0.113.9", body)
        _, _, _, body = ids.notice_with_summary(notice, None)
        self.assertIn("todavia no termino", body)


class _NoDb:
    async def __aenter__(self):
        return SimpleNamespace(get=mock.AsyncMock(return_value=None), commit=mock.AsyncMock())

    async def __aexit__(self, *exc):
        return False


class NotifyAfterAiTests(unittest.TestCase):
    """Los eventos locales avisan con el analisis de la IA, no antes."""

    def run_summarize(self, ask):
        sent = []
        with mock.patch.object(ids.ai, "ask", ask), mock.patch.object(ids, "SessionLocal", _NoDb),                 mock.patch.object(ids.notify, "notify_later", lambda *a: sent.append(a)),                 mock.patch.object(ids, "NOTIFY_AFTER_AI_SECONDS", 0.2):
            asyncio.run(ids._summarize("e1", "prompt", ("k", "warning", "titulo", "cuerpo")))
        return sent

    def test_waits_for_the_ai(self):
        sent = self.run_summarize(mock.AsyncMock(return_value="Es nginx de systemd: legitimo."))
        self.assertEqual(len(sent), 1)
        self.assertIn("Es nginx de systemd", sent[0][3])

    def test_slow_ai_still_notifies(self):
        async def slow(_):
            await asyncio.sleep(0.5)
            return "tarde"
        sent = self.run_summarize(slow)
        self.assertEqual(len(sent), 1)
        self.assertIn("todavia no termino", sent[0][3])

    def test_failed_ai_still_notifies(self):
        sent = self.run_summarize(mock.AsyncMock(side_effect=RuntimeError("sin ollama")))
        self.assertEqual(len(sent), 1)
        self.assertIn("todavia no termino", sent[0][3])


class AttackMapTests(unittest.TestCase):
    def test_home(self):
        self.assertEqual(attack_map.parse_home("-33.45,-70.66"), (-33.45, -70.66))
        self.assertIsNone(attack_map.parse_home(""))
        self.assertIsNone(attack_map.parse_home("100,0"))
        self.assertIsNone(attack_map.parse_home("a,b"))


if __name__ == "__main__":
    unittest.main()
