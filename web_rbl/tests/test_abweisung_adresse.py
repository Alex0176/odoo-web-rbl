# -*- coding: utf-8 -*-
"""Die 403-Abweisung nennt die Adresse des Anfragenden und die UTC-Zeit."""
from unittest.mock import patch

from werkzeug.exceptions import Forbidden

from odoo.tests.common import TransactionCase, tagged

from ..models import ir_http as modul
from .test_rechtsseiten import ADRESSE, MODUL, _anfrage


@tagged("post_install", "-at_install")
class TestAbweisungAdresse(TransactionCase):

    def setUp(self):
        super().setUp()
        modul._SEITEN_CACHE.clear()
        self.http = self.env.registry["ir.http"]
        Param = self.env["ir.config_parameter"].sudo()
        Param.set_param("web_rbl.aktiv", "1")
        Param.set_param("web_rbl.sperren_aktiv", "1")
        Param.set_param("web_rbl.koeder_aktiv", "0")
        self.env["web.rbl.eintrag"].sudo().search(
            [("adresse", "=", ADRESSE)]).unlink()
        self.env["web.rbl.freiliste"].sudo().search([]).unlink()
        Eintrag = type(self.env["web.rbl.eintrag"])
        Herkunft = type(self.env["web.rbl.herkunft"])
        for p in (
            patch.object(Herkunft, "adresse", lambda s: ADRESSE),
            patch.object(Eintrag, "treffer_eigene_transaktion",
                         lambda s, *a, **k: None),
        ):
            p.start()
            self.addCleanup(p.stop)

    def _gesperrt_pruefen(self, antwort, pfad="/"):
        self.env["ir.config_parameter"].sudo().set_param(
            "web_rbl.antwort", antwort)
        self.env["web.rbl.eintrag"].sudo().search(
            [("adresse", "=", ADRESSE)]).unlink()
        self.env["web.rbl.eintrag"].sudo().create({
            "adresse": ADRESSE, "zustand": "dauerhaft",
            "erstmals": "2026-12-16 12:59:18"})
        with patch(MODUL, _anfrage(self.env, b"", pfad)):
            return self.http._rbl_pruefen(pfad)

    def test_antwortarten_nennen_adresse_und_zeit(self):
        for antwort in ("leise", "forbidden"):
            with self.subTest(antwort=antwort):
                fehler = self._gesperrt_pruefen(antwort)
                self.assertIsInstance(fehler, Forbidden)
                self.assertEqual(fehler.code, 403)
                self.assertIn("Your IP address: %s." % ADRESSE, fehler.description)
                self.assertRegex(fehler.description, r"Time: \d{4}-\d\d-\d\d \d\d:\d\d:\d\d UTC")
                self.assertIn(ADRESSE, fehler.get_body())
                self.env["web.rbl.eintrag"].sudo().search(
                    [("adresse", "=", ADRESSE)]).unlink()

    def test_text_wird_maskiert(self):
        fehler = self.http._rbl_forbidden("<script>x</script>")
        self.assertNotIn("<script>", fehler.get_body())

    def test_ohne_adresse_standardtext(self):
        self.assertEqual(self.http._rbl_forbidden().description,
                         Forbidden.description)

    def test_rechtsseite_bleibt_frei_sonde_bleibt_403(self):
        self.assertIsNone(self._gesperrt_pruefen("leise", "/datenschutz"))
        fehler = self._gesperrt_pruefen("leise", "/.env")
        self.assertIsInstance(fehler, Forbidden)
        self.assertIn(ADRESSE, fehler.description)
