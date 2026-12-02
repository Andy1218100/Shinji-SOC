"""Hosts sin reportar: caidas, avisos y porcentaje de disponibilidad."""

import asyncio
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest import mock

from app.services import availability
from tests.helpers import override

NOW = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)


class _Result:
    def __init__(self, rows):
        self.rows = rows

    def scalars(self):
        return self

    def all(self):
        return self.rows


class FakeSession:
    """execute() devuelve primero los hosts y despues las caidas abiertas."""

    def __init__(self, hosts, open_outages):
        self.results = [hosts, open_outages]
        self.added = []
        self.commits = 0

    async def execute(self, _stmt):
        return _Result(self.results.pop(0))

    def add(self, obj):
        self.added.append(obj)

    async def commit(self):
        self.commits += 1


def host(name="AMP", seconds_ago=10, host_id="h1"):
    last = None if seconds_ago is None else NOW - timedelta(seconds=seconds_ago)
    return SimpleNamespace(id=host_id, name=name, last_seen=last, created_at=NOW - timedelta(days=60))


def outage(started_ago, ended_ago=None, host_id="h1"):
    return SimpleNamespace(host_id=host_id, started_at=NOW - timedelta(seconds=started_ago),
                           ended_at=None if ended_ago is None else NOW - timedelta(seconds=ended_ago))


def run_check(hosts, open_outages):
    session = FakeSession(hosts, open_outages)
    sent = []
    with override(host_offline_seconds=180), \
            mock.patch.object(availability.notify, "notify_later", lambda *a: sent.append(a)):
        notices = asyncio.run(availability.check_once(session, now=NOW, wait_after_start=False))
    return session, notices, sent


class CheckTests(unittest.TestCase):
    def test_silent_host_opens_outage_and_notifies(self):
        session, notices, sent = run_check([host(seconds_ago=600)], [])
        self.assertEqual(len(session.added), 1)
        self.assertEqual(session.added[0].started_at, NOW - timedelta(seconds=600))
        self.assertEqual(session.commits, 1)
        self.assertEqual(len(sent), 1)
        key, severity, title, body = sent[0]
        self.assertEqual((key, severity), ("offline|h1", "critical"))
        self.assertIn("sin reportar", title)
        self.assertIn("hace 10 min", body)

    def test_reporting_host_does_nothing(self):
        session, notices, sent = run_check([host(seconds_ago=20)], [])
        self.assertEqual((session.added, notices, sent, session.commits), ([], [], [], 0))

    def test_never_reported_is_not_down(self):
        _, notices, _ = run_check([host(seconds_ago=None)], [])
        self.assertEqual(notices, [])

    def test_already_open_outage_does_not_repeat(self):
        session, notices, _ = run_check([host(seconds_ago=900)], [outage(900)])
        self.assertEqual((session.added, notices), ([], []))

    def test_back_closes_outage(self):
        o = outage(3600)
        session, _, sent = run_check([host(seconds_ago=5)], [o])
        self.assertEqual(o.ended_at, NOW - timedelta(seconds=5))  # el reporte con que volvio
        self.assertEqual(sent[0][0], "online|h1")
        self.assertIn("1 h", sent[0][3])

    def test_waits_after_panel_start(self):
        session = FakeSession([host(seconds_ago=600)], [])
        with override(host_offline_seconds=10**9):
            self.assertEqual(asyncio.run(availability.check_once(session, now=NOW)), [])


class UptimeTests(unittest.TestCase):
    def test_downtime_clipped_to_period(self):
        since, until = NOW - timedelta(hours=10), NOW
        outages = [
            outage(started_ago=11 * 3600, ended_ago=9 * 3600),  # 1 h dentro del periodo
            outage(started_ago=1800),  # abierta: 30 min hasta ahora
        ]
        self.assertEqual(availability.downtime_seconds(outages, since, until), 3600 + 1800)

    def test_overlapping_outages_count_once(self):
        since, until = NOW - timedelta(hours=1), NOW
        outages = [outage(started_ago=1800, ended_ago=600), outage(started_ago=900)]
        self.assertEqual(availability.downtime_seconds(outages, since, until), 1800)

    def test_duration_text(self):
        self.assertEqual(availability.duration_text(42), "42 s")
        self.assertEqual(availability.duration_text(600), "10 min")
        self.assertEqual(availability.duration_text(3 * 3600 + 300), "3 h 5 min")
        self.assertEqual(availability.duration_text(26 * 3600), "1 d 2 h")


if __name__ == "__main__":
    unittest.main()
