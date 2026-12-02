import tempfile
import unittest
from pathlib import Path
from unittest import mock

from app.core.config import settings
from app.services import app_settings
from tests.helpers import override

ENV = """# Comentario del usuario
POSTGRES_PASSWORD=secreto
AI_BACKEND=ollama
# otro comentario
OLLAMA_MODEL=qwen2.5:3b
"""


class EnvFileTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = Path(self.dir.name) / ".env"
        self.path.write_text(ENV, encoding="utf-8")
        self.patch = mock.patch.object(app_settings, "ENV_FILE", self.path)
        self.patch.start()

    def tearDown(self):
        self.patch.stop()
        self.dir.cleanup()

    def test_update_in_place_keeps_comments_and_appends_new(self):
        with override(ollama_model=settings.ollama_model, ids_window_seconds=settings.ids_window_seconds):
            app_settings.update({"OLLAMA_MODEL": "llama3.1:8b", "IDS_WINDOW_SECONDS": "120"})
            self.assertEqual(settings.ollama_model, "llama3.1:8b")
            self.assertEqual(settings.ids_window_seconds, 120)
        lines = self.path.read_text(encoding="utf-8").splitlines()
        self.assertIn("# Comentario del usuario", lines)
        self.assertIn("# otro comentario", lines)
        self.assertEqual(lines[4], "OLLAMA_MODEL=llama3.1:8b")  # misma linea que antes
        self.assertEqual(lines[-1], "IDS_WINDOW_SECONDS=120")

    def test_invalid_values_leave_file_untouched(self):
        before = self.path.read_text(encoding="utf-8")
        for bad in ({"IDS_WINDOW_SECONDS": "5"}, {"POSTGRES_PASSWORD": "x"}, {"CLAUDE_MODEL": "a\nEVIL=1"},
                    {"NTFY_URL": "ntfy.sh/tema"}, {"SMTP_TO": "sin-arroba"}):
            with self.assertRaises(ValueError, msg=str(bad)):
                app_settings.update(bad)
        with override(anthropic_api_key=""):
            with self.assertRaises(ValueError):
                app_settings.update({"AI_BACKEND": "claude"})
        self.assertEqual(self.path.read_text(encoding="utf-8"), before)

    def test_range_error_names_the_unit(self):
        # El label ya no lleva "(segundos)": la unidad tiene que estar en el error.
        with self.assertRaisesRegex(ValueError, "entre 10 y 3600 segundos"):
            app_settings.parse(app_settings.BY_KEY["IDS_WINDOW_SECONDS"], "5")
        with self.assertRaisesRegex(ValueError, "entre 1 y 168 horas"):
            app_settings.parse(app_settings.BY_KEY["BACKUP_INTERVAL_HOURS"], "500")

    def test_public_view_never_exposes_secrets(self):
        with override(anthropic_api_key="sk-ant-muy-secreta-1234", audit_api_token="token-largo-de-prueba-9876"):
            view = app_settings.public_view()
        for f in view["fields"]:
            if f["kind"] == "secret":
                self.assertIsNone(f["value"])
        dump = str(view)
        self.assertNotIn("sk-ant-muy-secreta", dump)
        self.assertNotIn("token-largo-de-prueba", dump)


class ThemeTests(unittest.TestCase):
    """Tema visual (UI_THEME): clasico por defecto, evangelion opcional."""

    def test_setting_accepts_only_known_themes(self):
        field = app_settings.BY_KEY["UI_THEME"]
        self.assertEqual(field.choices, ("clasico", "evangelion"))
        self.assertEqual(app_settings.parse(field, "evangelion"), "evangelion")
        with self.assertRaises(ValueError):
            app_settings.parse(field, "rosa")

    def test_default_is_the_classic_theme(self):
        self.assertEqual(type(settings).model_fields["ui_theme"].default, "clasico")

    def test_login_page_loads_the_theme_only_when_chosen(self):
        from app.api.dashboard import templates

        page = templates.env.get_template("login.html")
        with override(ui_theme="clasico"):
            html = page.render(request=None)
            self.assertIn('data-theme="clasico"', html)
            self.assertNotIn("theme-evangelion.css", html)
            self.assertNotIn("Shippori", html)
        with override(ui_theme="evangelion"):
            html = page.render(request=None)
            self.assertIn('data-theme="evangelion"', html)
            self.assertIn("/static/css/theme-evangelion.css", html)
        with override(ui_theme="otro"):  # valor viejo o roto en el .env: tema clasico
            self.assertIn('data-theme="clasico"', page.render(request=None))


if __name__ == "__main__":
    unittest.main()
