"""Informe de IA del host: fuera del pedido del agente y uno por host a la vez.

Caso real: el ingreso esperaba a la IA, el agente (que espera 30 s) daba el
envio por fallido y lo reenviaba al minuto, y cada reenvio sumaba otro
informe a la cola de Ollama: CPU al 600 % y 19 ReadTimeout en 30 min."""
import asyncio
import unittest
from unittest import mock

from app.services import system_report


class SingleFlightTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        system_report._running.clear()
        system_report._again.clear()
        self.calls = 0
        self.active = 0
        self.max_active = 0
        self.release = asyncio.Event()

    async def fake_once(self, host_id):
        self.calls += 1
        self.active += 1
        self.max_active = max(self.max_active, self.active)
        await self.release.wait()
        self.active -= 1
        return True

    async def test_resends_while_running_do_not_pile_up(self):
        with mock.patch.object(system_report, "_summarize_once", self.fake_once):
            first = system_report.summarize_later("h1")
            await asyncio.sleep(0)
            # 19 reenvios del agente mientras la IA trabaja
            for _ in range(19):
                self.assertIs(system_report.summarize_later("h1"), first)
            self.assertTrue(system_report.summarizing("h1"))
            self.release.set()
            await first
        # el primero y UNA repeticion con el ultimo informe, nunca en paralelo
        self.assertEqual(self.calls, 2)
        self.assertEqual(self.max_active, 1)
        self.assertFalse(system_report.summarizing("h1"))

    async def test_without_resends_runs_once(self):
        self.release.set()
        with mock.patch.object(system_report, "_summarize_once", self.fake_once):
            await system_report.summarize_later("h1")
        self.assertEqual(self.calls, 1)

    async def test_hosts_are_independent(self):
        with mock.patch.object(system_report, "_summarize_once", self.fake_once):
            a = system_report.summarize_later("h1")
            b = system_report.summarize_later("h2")
            self.assertIsNot(a, b)
            await asyncio.sleep(0)
            self.release.set()
            await asyncio.gather(a, b)
        self.assertEqual(self.calls, 2)

    async def test_failure_frees_the_host(self):
        async def boom(host_id):
            raise RuntimeError("fallo inesperado")
        with mock.patch.object(system_report, "_summarize_once", boom):
            with self.assertRaises(RuntimeError):
                await system_report.summarize_later("h1")
        self.assertFalse(system_report.summarizing("h1"))


class FakeResult:
    def __init__(self, value):
        self.value = value

    def scalars(self):
        return self

    def all(self):
        return self.value


class FakeSession:
    def __init__(self, host_ids):
        self.host_ids = host_ids

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def execute(self, stmt):
        return FakeResult(self.host_ids)


class RetryTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        system_report._running.clear()
        system_report._again.clear()

    async def test_retry_skips_host_being_summarized(self):
        done = []

        async def fake_once(host_id):
            done.append(host_id)
            return True

        busy = asyncio.get_running_loop().create_future()
        system_report._running["h1"] = busy  # un envio del agente lo esta generando
        try:
            with mock.patch.object(system_report, "SessionLocal", lambda: FakeSession(["h1", "h2"])), \
                    mock.patch.object(system_report, "_summarize_once", fake_once):
                await system_report.retry_missing_summaries()
        finally:
            busy.cancel()
            system_report._running.clear()
        self.assertEqual(done, ["h2"])
        self.assertNotIn("h1", system_report._again)


if __name__ == "__main__":
    unittest.main()
