"""Reportes de eventos de seguridad: listado en CSV o PDF (con filtros y la
disponibilidad de cada host en el periodo) y reporte de un incidente en PDF.

Los PDF usan ReportLab (BSD) con la fuente Helvetica que trae el propio PDF,
sin archivos de fuentes: cubre el espanol (Windows-1252); lo que no entre ahi
(p. ej. caracteres de otros alfabetos en un User-Agent) sale como "?".
"""

import csv
import io
from datetime import date, datetime, time, timedelta, timezone
from xml.sax.saxutils import escape
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import KeepTogether, LongTable, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.services.ids import ACTION_LABELS, KIND_LABELS

SEVERITY_ORDER = {"info": 0, "warning": 1, "critical": 2}
SEVERITY_LABELS = {"info": "Info", "warning": "Advertencia", "critical": "Crítico"}
STATUS_LABELS = {"open": "Abierto", "approved": "Aprobado", "dismissed": "Descartado",
                 "allowed": "Proceso conocido (solo historial)"}
COMMAND_LABELS = {"pending": "esperando al agente", "done": "ejecutada por el agente", "failed": "el agente no pudo"}
SERVICE_LABELS = {"ssh": "SSH", "pve": "web de Proxmox"}
HIT_LABELS = {"SSH": "Logins fallidos por SSH", "PROXMOX": "Logins fallidos en la web de Proxmox",
              "WAF": "Peticiones detectadas por el WAF", "WEB": "Peticiones a rutas de escaner"}
CSV_MAX_ROWS = 50000
PDF_MAX_ROWS = 2000
VALUE_CHARS = 600

# Que significa cada clave de SecurityEvent.detail (las que no estan aqui se
# muestran con su nombre). "context" y "senales" tienen su propia seccion.
DETAIL_LABELS = {
    "quien": "Quién lo lanzó",
    "path": "Ruta pedida", "method": "Método", "user_agent": "User-Agent",
    "requests_in_window": "Peticiones en la ventana", "not_found_in_window": "Respuestas 404 en la ventana",
    "window_seconds": "Ventana (segundos)",
    "service": "Servicio", "failures": "Intentos fallidos", "users": "Usuarios probados",
    "distinct_users": "Usuarios distintos", "root_targeted": "Intentó con root", "user": "Cuenta",
    "proto": "Protocolo", "port": "Puerto", "address": "Dirección de escucha", "process": "Proceso", "pid": "PID",
    "cmdline": "Comando", "parent_cmdline": "Proceso padre",
    "remote_ip": "IP remota", "remote_port": "Puerto remoto",
    "hits": "Peticiones", "blocked": "Bloqueadas por el WAF", "mode": "Modo del WAF",
    "attack_types": "Tipos de ataque", "top_rules": "Reglas OWASP CRS", "sample_uri": "Ruta de ejemplo",
    "rule": "Regla", "status_code": "Respuesta del servidor",
    "target": "Objetivo", "info": "Detalle", "veces": "Veces", "ultima": "Última vez", "sin_permiso": "Sin permiso de sudo",
    "uid_0": "UID 0 (otra cuenta root)", "antes": "Antes, desde esa IP", "peticiones_waf": "Peticiones al WAF (24 h)",
    "rutas_de_escaner": "Rutas de escáner o protegidas (24 h)", "eventos_web": "Eventos web (24 h)", "horas": "Horas revisadas", "correlacion": "Correlación",
    "proceso_conocido": "Regla de proceso conocido", "repeticiones": "Veces en 24 h", "ultimo_origen": "Último puerto o destino", "ultimo_visto": "Visto por última vez", "lista_de_amenazas": "En lista de redes maliciosas",
    "detras_de_proxy": "IP de un proxy o tunel", "ip_de_proxy": "IP de un proxy o tunel",
    "rutas_sospechosas": "Rutas de escáner en la ventana", "bloqueo_automatico": "Bloqueo automático",
    "bloqueo_sugerido": "Duración sugerida para el próximo bloqueo", "bloqueo_extendido": "Bloqueo extendido",
}
# El historial de la correlacion ya va resumido en "antes".
DETAIL_SKIP = {"context", "senales", "eventos_web", "peticiones_waf", "rutas_de_escaner", "horas"}


# ----------------------------------------------------------------- fechas

def zone(name: str | None):
    try:
        return ZoneInfo(name) if name else timezone.utc
    except (ZoneInfoNotFoundError, ValueError):
        return timezone.utc


def period(since: date | None, until: date | None, tz, now: datetime | None = None,
           default_days: int = 30) -> tuple[datetime, datetime]:
    """Dias completos en la zona horaria de quien pide el reporte. `until`
    incluye todo ese dia. Sin fechas: los ultimos `default_days` dias."""
    now = now or datetime.now(timezone.utc)
    end = datetime.combine(until + timedelta(days=1), time(), tz) if until else now
    start = datetime.combine(since, time(), tz) if since else end - timedelta(days=default_days)
    return start.astimezone(timezone.utc), min(end, now).astimezone(timezone.utc)


def fmt(dt: datetime | None, tz, seconds: bool = False) -> str:
    if dt is None:
        return ""
    return dt.astimezone(tz).strftime("%d/%m/%Y %H:%M:%S" if seconds else "%d/%m/%Y %H:%M")


def tz_label(tz) -> str:
    return getattr(tz, "key", None) or "UTC"


# ----------------------------------------------------------------- textos

def _cap(text: str) -> str:
    return text[:1].upper() + text[1:]


def kind_label(kind: str) -> str:
    return _cap(KIND_LABELS.get(kind, kind))


def origin_text(e) -> str:
    ip = e.source_ip or ""
    if ip.startswith("local:"):
        return "Local (proceso del host)"
    place = ", ".join(p for p in (e.geo_city, e.geo_country) if p)
    return f"{ip} ({place})" if ip and place else ip or "-"


def response_text(e, command) -> str:
    """Que se hizo con el evento, en una frase."""
    if e.status == "approved":
        action = ACTION_LABELS.get(e.suggested_action, e.suggested_action or "accion")
        duration = (command.payload or {}).get("duration") if command is not None else None
        if duration:
            from app.services import blocking

            action += f" por {blocking.label(duration)}"
        who = "Automático" if e.decided_by == "automatico" else "Aprobado"
        if command is None:
            return f"{who}: {action}"
        text = f"{who}: {action}, {COMMAND_LABELS.get(command.status, command.status)}"
        if command.status == "failed" and command.result:
            text += f" ({command.result[:200]})"
        return text
    if e.status == "dismissed":
        return "Descartado sin acción"
    if e.status == "allowed":
        return "Proceso conocido: queda en el historial sin avisar"
    if e.suggested_action:
        return f"Pendiente: se sugiere {ACTION_LABELS.get(e.suggested_action, e.suggested_action)}"
    return "Abierto, sin acción sugerida"


def value_text(value) -> str:
    if isinstance(value, bool):
        return "sí" if value else "no"
    if isinstance(value, dict):
        return "; ".join(f"{k}: {value_text(v)}" for k, v in value.items() if v not in (None, "", [], {}))
    if isinstance(value, (list, tuple)):
        return ", ".join(value_text(v) for v in value)
    return "" if value is None else str(value)


def detail_rows(detail: dict) -> list[tuple[str, str]]:
    rows = []
    for key, value in (detail or {}).items():
        if key in DETAIL_SKIP or value in (None, "", [], {}):
            continue
        if key == "service":
            value = SERVICE_LABELS.get(value, value)
        text = value_text(value)
        if len(text) > VALUE_CHARS:
            text = text[:VALUE_CHARS] + "..."
        rows.append((DETAIL_LABELS.get(key, key), text))
    return rows


def matches(e, min_severity: str | None) -> bool:
    return not min_severity or SEVERITY_ORDER.get(e.severity, 1) >= SEVERITY_ORDER.get(min_severity, 0)


def filters_text(start, end, tz, min_severity, host_name, status) -> str:
    parts = [f"del {fmt(start, tz)} al {fmt(end, tz)} ({tz_label(tz)})"]
    parts.append(f"severidad {SEVERITY_LABELS.get(min_severity, min_severity).lower()} o mayor"
                 if min_severity and min_severity != "info" else "todas las severidades")
    parts.append(f"host {host_name}" if host_name else "todos los hosts")
    if status:
        parts.append(f"estado {STATUS_LABELS.get(status, status).lower()}")
    return "; ".join(parts)


# ----------------------------------------------------------------- CSV

def _cell(value) -> str:
    """Una celda que empieza con = + - @ la abre Excel como formula: con un
    apostrofo delante queda como texto (inyeccion CSV)."""
    text = value_text(value).replace("\r", " ").replace("\n", " ")
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t") else text


CSV_HEADER = ["fecha", "host", "tipo", "severidad", "estado", "ip_origen", "pais", "ciudad", "accion_sugerida",
              "respuesta", "decidido_por", "decidido_el", "analisis_ia", "id"]


def events_csv(events, host_names: dict, commands: dict, tz) -> str:
    out = io.StringIO()
    out.write("﻿")  # BOM: Excel abre el UTF-8 con los acentos bien
    writer = csv.writer(out)
    writer.writerow(CSV_HEADER)
    for e in events[:CSV_MAX_ROWS]:
        writer.writerow([_cell(v) for v in (
            e.created_at.astimezone(tz).isoformat(timespec="seconds"),
            host_names.get(e.host_id, ""), kind_label(e.kind), SEVERITY_LABELS.get(e.severity, e.severity),
            STATUS_LABELS.get(e.status, e.status), e.source_ip or "", e.geo_country or "", e.geo_city or "",
            ACTION_LABELS.get(e.suggested_action, e.suggested_action or ""), response_text(e, commands.get(e.id)),
            e.decided_by or "", e.decided_at.astimezone(tz).isoformat(timespec="seconds") if e.decided_at else "",
            e.ai_summary or "", str(e.id),
        )])
    return out.getvalue()


# ----------------------------------------------------------------- PDF

INK = colors.HexColor("#1b1f24")
MUTED = colors.HexColor("#5b6470")
RULE = colors.HexColor("#d5d9de")
HEAD_BG = colors.HexColor("#eef1f4")
SEVERITY_COLORS = {"critical": colors.HexColor("#b42318"), "warning": colors.HexColor("#b54708"),
                   "info": colors.HexColor("#475467")}


def _clean(text) -> str:
    """Texto seguro para un Paragraph: solo Windows-1252 y sin marcado (los
    datos vienen de logs: un "<" de una ruta no debe interpretarse)."""
    text = value_text(text).encode("cp1252", "replace").decode("cp1252")
    return escape(text).replace("\n", "<br/>")


def _styles():
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle("t", parent=base["Title"], fontName="Helvetica-Bold", fontSize=17, leading=21,
                                alignment=TA_LEFT, textColor=INK, spaceAfter=2 * mm),
        "h2": ParagraphStyle("h2", parent=base["Heading2"], fontName="Helvetica-Bold", fontSize=11.5, leading=14,
                             textColor=INK, spaceBefore=5 * mm, spaceAfter=2 * mm),
        "body": ParagraphStyle("b", parent=base["BodyText"], fontName="Helvetica", fontSize=9, leading=12,
                               textColor=INK),
        "small": ParagraphStyle("s", parent=base["BodyText"], fontName="Helvetica", fontSize=7.5, leading=9.5,
                                textColor=INK),
        "muted": ParagraphStyle("m", parent=base["BodyText"], fontName="Helvetica", fontSize=8, leading=10.5,
                                textColor=MUTED),
        "label": ParagraphStyle("l", parent=base["BodyText"], fontName="Helvetica-Bold", fontSize=8.5, leading=11,
                                textColor=MUTED),
    }


def _p(text, style) -> Paragraph:
    return Paragraph(_clean(text), style)


def _sev(severity: str, style) -> Paragraph:
    color = SEVERITY_COLORS.get(severity, MUTED).hexval()[2:]
    return Paragraph(f'<font color="#{color}"><b>{_clean(SEVERITY_LABELS.get(severity, severity))}</b></font>', style)


def _kv_table(rows, styles, width) -> Table:
    data = [[_p(k, styles["label"]), v if isinstance(v, Paragraph) else _p(v or "-", styles["body"])]
            for k, v in rows]
    table = Table(data, colWidths=[42 * mm, width - 42 * mm], hAlign="LEFT")
    table.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LINEBELOW", (0, 0), (-1, -1), 0.4, RULE),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
    ]))
    return table


def _grid(data, widths, repeat=1) -> LongTable:
    table = LongTable(data, colWidths=widths, repeatRows=repeat, hAlign="LEFT")
    table.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("BACKGROUND", (0, 0), (-1, 0), HEAD_BG),
        ("LINEBELOW", (0, 0), (-1, -1), 0.4, RULE),
        ("TOPPADDING", (0, 0), (-1, -1), 2.5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5),
        ("LEFTPADDING", (0, 0), (-1, -1), 3),
        ("RIGHTPADDING", (0, 0), (-1, -1), 3),
    ]))
    return table


def _build(story, pagesize, footer: str) -> bytes:
    buf = io.BytesIO()

    def on_page(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(MUTED)
        canvas.drawString(doc.leftMargin, 9 * mm, footer.encode("cp1252", "replace").decode("cp1252"))
        canvas.drawRightString(doc.pagesize[0] - doc.rightMargin, 9 * mm, f"Página {doc.page}")
        canvas.restoreState()

    doc = SimpleDocTemplate(buf, pagesize=pagesize, leftMargin=15 * mm, rightMargin=15 * mm,
                            topMargin=15 * mm, bottomMargin=17 * mm, title="Shinji SOC", author="Shinji SOC")
    doc.build(story, onFirstPage=on_page, onLaterPages=on_page)
    return buf.getvalue()


def events_pdf(events, host_names: dict, commands: dict, availability: list[dict], *, tz, start, end,
               filters: str, generated_by: str, now: datetime | None = None) -> bytes:
    """Listado de eventos con resumen por severidad y tipo y la disponibilidad
    de cada host en el periodo."""
    now = now or datetime.now(timezone.utc)
    st = _styles()
    pagesize = landscape(A4)
    width = pagesize[0] - 30 * mm
    story = [
        _p("Reporte de eventos de seguridad", st["title"]),
        _p(f"Filtros: {filters}", st["muted"]),
        _p(f"Generado el {fmt(now, tz)} ({tz_label(tz)}) por {generated_by}.", st["muted"]),
    ]

    by_sev = {s: 0 for s in ("critical", "warning", "info")}
    by_kind: dict[str, int] = {}
    for e in events:
        by_sev[e.severity] = by_sev.get(e.severity, 0) + 1
        by_kind[e.kind] = by_kind.get(e.kind, 0) + 1
    story += [_p("Resumen", st["h2"]),
              _p(f"{len(events)} eventos: {by_sev['critical']} críticos, {by_sev['warning']} advertencias, "
                 f"{by_sev['info']} informativos.", st["body"])]
    if by_kind:
        rows = [[_p("Tipo", st["label"]), _p("Eventos", st["label"])]]
        rows += [[_p(kind_label(k), st["body"]), _p(str(n), st["body"])]
                 for k, n in sorted(by_kind.items(), key=lambda kv: -kv[1])]
        story += [Spacer(1, 2 * mm), _grid(rows, [width * 0.5, 30 * mm])]

    if availability:
        story.append(_p("Disponibilidad de los hosts", st["h2"]))
        story.append(_p("Porcentaje del periodo en que cada host mandó datos al panel (un host cuenta como caído "
                        "cuando pasa el tiempo de \"Host sin reportar\" sin enviar métricas).", st["muted"]))
        rows = [[_p(h, st["label"]) for h in ("Host", "Disponibilidad", "Caídas", "Tiempo sin reportar")]]
        for a in availability:
            pct = "-" if a["percent"] is None else f"{a['percent']:.2f} %"
            rows.append([_p(a["host"], st["body"]), _p(pct, st["body"]), _p(str(a["outages"]), st["body"]),
                         _p(a["downtime"], st["body"])])
        story += [Spacer(1, 2 * mm), _grid(rows, [width * 0.35, 35 * mm, 25 * mm, 45 * mm])]

    story.append(_p("Eventos", st["h2"]))
    if not events:
        story.append(_p("No hay eventos con estos filtros.", st["body"]))
    else:
        if len(events) > PDF_MAX_ROWS:
            story.append(_p(f"Se muestran los {PDF_MAX_ROWS} más recientes de {len(events)}; el CSV los trae todos.",
                            st["muted"]))
        header = ["Fecha", "Host", "Tipo", "Severidad", "Origen", "Respuesta", "Análisis de la IA"]
        rows = [[_p(h, st["label"]) for h in header]]
        for e in events[:PDF_MAX_ROWS]:
            summary = (e.ai_summary or "")
            rows.append([
                _p(fmt(e.created_at, tz), st["small"]), _p(host_names.get(e.host_id, ""), st["small"]),
                _p(kind_label(e.kind), st["small"]), _sev(e.severity, st["small"]),
                _p(origin_text(e), st["small"]), _p(response_text(e, commands.get(e.id)), st["small"]),
                _p(summary[:280] + ("..." if len(summary) > 280 else ""), st["small"]),
            ])
        story.append(_grid(rows, [24 * mm, 22 * mm, 40 * mm, 19 * mm, 38 * mm, 45 * mm, width - 188 * mm]))
    return _build(story, pagesize, f"Shinji SOC - reporte de eventos - {fmt(start, tz)} a {fmt(end, tz)}")


def incident_pdf(e, *, host_name: str, commands: list, related: list, hits: list[tuple[str, int]], tz,
                 generated_by: str, now: datetime | None = None) -> bytes:
    """Reporte de un incidente: que paso, evidencia, analisis, respuesta y
    linea de tiempo."""
    now = now or datetime.now(timezone.utc)
    st = _styles()
    width = A4[0] - 30 * mm
    detail = e.detail or {}
    last_command = commands[-1] if commands else None
    story = [
        _p(f"Reporte de incidente: {kind_label(e.kind)}", st["title"]),
        _p(f"Generado el {fmt(now, tz)} ({tz_label(tz)}) por {generated_by}. Evento {e.id}.", st["muted"]),
        _p("Identificación", st["h2"]),
        _kv_table([
            ("Tipo", kind_label(e.kind)),
            ("Severidad", _sev(e.severity, st["body"])),
            ("Estado", STATUS_LABELS.get(e.status, e.status)),
            ("Host", host_name),
            ("Detectado", f"{fmt(e.created_at, tz, seconds=True)} ({tz_label(tz)})"),
            ("Origen", origin_text(e)),
        ], st, width),
    ]

    rows = detail_rows(detail)
    if rows:
        story += [_p("Evidencia", st["h2"]), _kv_table(rows, st, width)]
    signals = detail.get("senales") or {}
    if signals.get("intrusion") or signals.get("legitimo"):
        story += [_p("Señales", st["h2"]), _kv_table([
            ("De intrusión", value_text(signals.get("intrusion")) or "ninguna"),
            ("De proceso legítimo", value_text(signals.get("legitimo")) or "ninguna"),
        ], st, width)]
    if hits:
        story += [_p("Intentos de la misma IP en este host", st["h2"]),
                  _p("Registrados en el mapa de ataques desde una hora antes del evento.", st["muted"]),
                  _kv_table([(service, str(n)) for service, n in hits], st, width)]

    story.append(_p("Análisis de la IA", st["h2"]))
    if e.ai_summary:
        source = {"claude": "Claude (auditor externo)", "ia_local": "IA local"}.get(e.ai_source, "IA local")
        story.append(_p(e.ai_summary, st["body"]))
        story.append(_p(f"Fuente: {source}" + (f". Revisado el {fmt(e.audited_at, tz)}." if e.audited_at else "."),
                        st["muted"]))
    else:
        story.append(_p("Sin análisis de la IA.", st["body"]))

    response = [
        ("Acción sugerida", ACTION_LABELS.get(e.suggested_action, e.suggested_action or "ninguna")),
        ("Respuesta", response_text(e, last_command)),
    ]
    if e.decided_by:
        response.append(("Decidido por", f"{e.decided_by}, el {fmt(e.decided_at, tz, seconds=True)}"))
    if last_command is not None:
        response.append(("Comando al agente", f"{ACTION_LABELS.get(last_command.action, last_command.action)}: {COMMAND_LABELS.get(last_command.status, last_command.status)}"))
        if last_command.result:
            response.append(("Resultado del agente", last_command.result[:VALUE_CHARS]))
    story += [_p("Respuesta", st["h2"]), _kv_table(response, st, width)]

    timeline = [(e.created_at, "Evento detectado")]
    if e.decided_at:
        timeline.append((e.decided_at, f"{STATUS_LABELS.get(e.status, e.status)} por {e.decided_by or '?'}"))
    for c in commands:
        timeline.append((c.created_at, f"Orden al agente: {ACTION_LABELS.get(c.action, c.action)}"))
        if c.completed_at:
            timeline.append((c.completed_at, f"{_cap(ACTION_LABELS.get(c.action, c.action))}: {COMMAND_LABELS.get(c.status, c.status)}"))
    timeline.sort(key=lambda item: item[0])
    story += [_p("Línea de tiempo", st["h2"]),
              _kv_table([(fmt(ts, tz, seconds=True), text) for ts, text in timeline], st, width)]

    if related:
        rows = [[_p(h, st["label"]) for h in ("Fecha", "Host", "Tipo", "Severidad", "Estado")]]
        for r, name in related:
            rows.append([_p(fmt(r.created_at, tz), st["small"]), _p(name, st["small"]),
                         _p(kind_label(r.kind), st["small"]), _sev(r.severity, st["small"]),
                         _p(STATUS_LABELS.get(r.status, r.status), st["small"])])
        story.append(KeepTogether([_p("Otros eventos de la misma IP", st["h2"]),
                                   _grid(rows, [28 * mm, 30 * mm, 62 * mm, 22 * mm, width - 142 * mm])]))
    return _build(story, A4, f"Shinji SOC - incidente {str(e.id)[:8]} - {host_name}")
