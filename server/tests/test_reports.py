"""Reportes de eventos: CSV, PDF del listado y del incidente."""

import csv
import io
import unittest
import uuid
from datetime import date, datetime, timedelta, timezone
from types import SimpleNamespace

from app.services import reports

NOW = datetime(2026, 12, 2, 15, 0, tzinfo=timezone.utc)
SANTIAGO = reports.zone("America/Santiago")


def event(**kw):
    base = dict(
        id=uuid.uuid4(), host_id="h1", kind="ssh_brute_force", severity="critical", status="approved",
        source_ip="203.0.113.7", geo_country="Chile", geo_city="Santiago", geo_iso="CL",
        suggested_action="block_ip", ai_summary="Fuerza bruta contra root desde una IP externa.",
        ai_source="ia_local", audited_at=None, decided_by="andy", decided_at=NOW - timedelta(minutes=5),
        created_at=NOW - timedelta(minutes=10),
        detail={"service": "ssh", "failures": 12, "users": ["root", "admin"], "distinct_users": 2,
                "root_targeted": True, "window_seconds": 600},
    )
    base.update(kw)
    return SimpleNamespace(**base)


def command(**kw):
    base = dict(action="block_ip", status="done", result="IP bloqueada con fail2ban", payload={"ip": "203.0.113.7"},
                created_at=NOW - timedelta(minutes=5), completed_at=NOW - timedelta(minutes=4))
    base.update(kw)
    return SimpleNamespace(**base)


class PeriodTests(unittest.TestCase):
    def test_full_days_in_local_zone(self):
        start, end = reports.period(date(2026, 11, 1), date(2026, 11, 30), SANTIAGO, now=NOW)
        # 1 de noviembre 00:00 en Santiago (UTC-3 en verano) = 03:00 UTC
        self.assertEqual(start, datetime(2026, 11, 1, 3, 0, tzinfo=timezone.utc))
        self.assertEqual(end, datetime(2026, 12, 1, 3, 0, tzinfo=timezone.utc))

    def test_until_today_stops_now(self):
        _, end = reports.period(None, date(2026, 12, 2), timezone.utc, now=NOW)
        self.assertEqual(end, NOW)

    def test_bad_zone_is_utc(self):
        self.assertIs(reports.zone("Marte/Olympus"), timezone.utc)
        self.assertIs(reports.zone(None), timezone.utc)


class TextTests(unittest.TestCase):
    def test_response(self):
        self.assertIn("ejecutada", reports.response_text(event(), command()))
        failed = reports.response_text(event(), command(status="failed", result="fail2ban no esta"))
        self.assertIn("no pudo", failed)
        self.assertIn("fail2ban no esta", failed)
        self.assertIn("Pendiente", reports.response_text(event(status="open"), None))
        self.assertIn("Descartado", reports.response_text(event(status="dismissed"), None))
        auto = reports.response_text(event(decided_by="automatico"),
                                     command(payload={"ip": "203.0.113.7", "duration": "5m", "auto": True}))
        self.assertTrue(auto.startswith("Automático: bloquear la IP por 5 min"), auto)

    def test_detail_rows(self):
        rows = dict(reports.detail_rows(event().detail))
        self.assertEqual(rows["Servicio"], "SSH")
        self.assertEqual(rows["Usuarios probados"], "root, admin")
        self.assertEqual(rows["Intentó con root"], "sí")
        self.assertNotIn("Contexto", rows)
        self.assertNotIn("context", dict(reports.detail_rows({"context": {"unit": "x"}, "port": 1})))


class CsvTests(unittest.TestCase):
    def test_columns_and_formula_injection(self):
        e = event(ai_summary="=HYPERLINK(\"http://x\")")
        text = reports.events_csv([e], {"h1": "AMP"}, {e.id: command()}, SANTIAGO)
        self.assertTrue(text.startswith("﻿"))
        rows = list(csv.reader(io.StringIO(text.lstrip("﻿"))))
        self.assertEqual(rows[0], reports.CSV_HEADER)
        row = dict(zip(rows[0], rows[1]))
        self.assertEqual(row["host"], "AMP")
        self.assertEqual(row["severidad"], "Crítico")
        self.assertTrue(row["fecha"].endswith("-03:00"))
        self.assertTrue(row["analisis_ia"].startswith("'="))


class PdfTests(unittest.TestCase):
    def test_events_pdf(self):
        events = [event(), event(kind="waf_attack", severity="warning", status="open", source_ip="198.51.100.4",
                                 detail={"hits": 3, "sample_uri": "/<script>alert(1)</script>"},
                                 ai_summary="Texto con caracteres raros: 中文 & <b>")]
        pdf = reports.events_pdf(events, {"h1": "AMP"}, {}, [
            {"host": "AMP", "percent": 99.5, "outages": 1, "downtime": "3 h 36 min"}],
            tz=SANTIAGO, start=NOW - timedelta(days=30), end=NOW, filters="prueba", generated_by="andy", now=NOW)
        self.assertTrue(pdf.startswith(b"%PDF"))
        self.assertGreater(len(pdf), 2000)

    def test_empty_events_pdf(self):
        pdf = reports.events_pdf([], {}, {}, [], tz=timezone.utc, start=NOW - timedelta(days=1), end=NOW,
                                 filters="x", generated_by="andy", now=NOW)
        self.assertTrue(pdf.startswith(b"%PDF"))

    def test_incident_pdf(self):
        e = event(kind="new_listener", source_ip="local:tcp/4444", suggested_action="kill_process",
                  detail={"port": 4444, "process": "nc", "cmdline": "nc -lvnp 4444 -e /bin/bash",
                          "quien": "a mano desde una sesion de andy", "context": {"unit": None},
                          "senales": {"intrusion": ["shell escuchando"], "legitimo": []}})
        pdf = reports.incident_pdf(e, host_name="AMP", commands=[command(action="kill_process")],
                                   related=[(event(), "AMP")], hits=[("Logins fallidos por SSH", 30)],
                                   tz=SANTIAGO, generated_by="andy", now=NOW)
        self.assertTrue(pdf.startswith(b"%PDF"))


if __name__ == "__main__":
    unittest.main()
