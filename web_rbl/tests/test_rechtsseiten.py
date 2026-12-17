# -*- coding: utf-8 -*-
"""Rechtsseiten werden immer bedient -- Sonden bleiben Sonden.

Vorfall 16.12.2026: Der Pruefer von Google Play bekam auf
``/en/datenschutz`` 403 und stand danach dauerhaft auf der Liste.
"""
from types import SimpleNamespace
from unittest.mock import patch

from werkzeug.exceptions import HTTPException

from odoo.tests.common import TransactionCase, tagged

from ..models import ir_http as modul
from ..models.ir_http import IrHttp as RblHttp

MODUL = "odoo.addons.web_rbl.models.ir_http.request"
ADRESSE = "203.0.113.35"

RECHTSWEGE = (
    "/datenschutz", "/impressum", "/konto-loeschen", "/robots.txt",
    "/security.txt", "/.well-known/security.txt",
    "/en/datenschutz", "/en/impressum", "/pl/impressum", "/cs/datenschutz",
    "/en_US/konto-loeschen", "/pt-br/impressum", "/ckb/datenschutz",
    "/sr/impressum", "/impressum/",
    "/Datenschutz",
)
DATEIEN = (
    "/web/assets/9/78edae5/web.assets_frontend_minimal.min.js",
    "/web/assets/9/cc3d31a/web.assets_frontend.min.css",
    "/web/image/website/9/logo/fleet365",
    "/web/static/lib/odoo_ui_icons/fonts/odoo_ui_icons.woff2",
    "/website/static/src/img/x.png",
)
# Alles, was weiterhin gesperrt bleiben muss -- auch unter den Vorsaetzen.
SONDEN = (
    "/.env", "/en/.env", "/.git/config", "/wp-login.php", "/wp-admin/",
    "/impressum.php", "/en/impressum.php", "/datenschutz.html",
    "/impressum/.env", "/datenschutz/wp-login.php",
    "/web/static/../../.env", "/web/assets/../../.git/config",
    "/web/image/x.php", "/web/static/.env", "/website/static/wp-login.php",
    "/web/assets//etc/passwd", "/robots.txt.php", "/security.txt/.env",
    "/.well-known/security.txt.bak", "/en/de/impressum", "/impressum.bak",
    "/web/login", "/web/database/manager", "/xmlrpc/2/common",
)


def _anfrage(env, abfrage=b"", pfad="/"):
    return SimpleNamespace(
        env=env, geoip=SimpleNamespace(country_code=""),
        httprequest=SimpleNamespace(
            query_string=abfrage, path=pfad, host="fleet365.eu",
            headers={"User-Agent": "PlayStore-Google"}, environ={}))


@tagged("post_install", "-at_install")
class TestRechtsseiten(TransactionCase):

    def setUp(self):
        super().setUp()
        modul._SEITEN_CACHE.clear()
        self.http = self.env.registry["ir.http"]
        Param = self.env["ir.config_parameter"].sudo()
        Param.set_param("web_rbl.aktiv", "1")
        Param.set_param("web_rbl.sperren_aktiv", "1")
        Param.set_param("web_rbl.muster.pflichtseite_fehlt", "sperren")
        # unabhaengig vom Datenbestand (Standard waere "melden")
        Param.set_param("web_rbl.muster.pflichtseite", "sperren")
        Param.set_param("web_rbl.koeder_aktiv", "0")
        # Die Pruefadresse darf keine Vorgeschichte haben (Test auf Datenkopie).
        self.env["web.rbl.eintrag"].sudo().search(
            [("adresse", "=", ADRESSE)]).unlink()
        self.env["web.rbl.freiliste"].sudo().search([]).unlink()
        self.buchungen = []
        Eintrag = type(self.env["web.rbl.eintrag"])
        Herkunft = type(self.env["web.rbl.herkunft"])
        for p in (
            patch.object(Herkunft, "adresse", lambda s: ADRESSE),
            patch.object(
                Eintrag, "treffer_eigene_transaktion",
                lambda s, *a, **k: self.buchungen.append(a)),
        ):
            p.start()
            self.addCleanup(p.stop)

    def _sperre(self, zustand="dauerhaft"):
        self.env["web.rbl.eintrag"].sudo().create({
            "adresse": ADRESSE, "zustand": zustand,
            "erstmals": "2026-12-16 12:59:18"})

    def _pruefen(self, pfad, abfrage=b""):
        with patch(MODUL, _anfrage(self.env, abfrage, pfad)):
            return self.http._rbl_pruefen(pfad)

    # -- die Ausdruecke selbst -------------------------------------------
    def test_ausdruck_trifft_nur_rechtsseiten(self):
        for pfad in RECHTSWEGE:
            with self.subTest(pfad=pfad):
                self.assertTrue(RblHttp.RECHTSSEITEN.match(pfad))
        for pfad in SONDEN + DATEIEN + (
                "/", "/shop", "/en", "/impressum\n", "/x/y/impressum",
                "/odoo-scan-app/datenschutz", "/datenschutz/alt"):
            with self.subTest(pfad=pfad):
                self.assertFalse(RblHttp.RECHTSSEITEN.match(pfad))

    def test_sonden_sind_nie_ausgenommen(self):
        for pfad in SONDEN:
            with self.subTest(pfad=pfad), \
                    patch(MODUL, _anfrage(self.env, b"", pfad)):
                self.assertFalse(self.http._rbl_rechtsweg_frei(pfad))

    # -- Verhalten im Anfrageweg -----------------------------------------
    def test_unbekannte_adresse_wird_nicht_gezaehlt(self):
        for pfad in RECHTSWEGE + DATEIEN:
            with self.subTest(pfad=pfad):
                self.assertIsNone(self._pruefen(pfad))
        self.assertEqual(self.buchungen, [])
        self.assertFalse(self.env["web.rbl.eintrag"].sudo().search(
            [("adresse", "=", ADRESSE)]))

    def test_gesperrte_adresse_bekommt_rechtsseiten(self):
        """Reihenfolge wie beim Pruefer am 16.12.: Seite, Dateien, Impressum."""
        for zustand in ("dauerhaft", "hochrisiko"):
            self.env["web.rbl.eintrag"].sudo().search(
                [("adresse", "=", ADRESSE)]).unlink()
            self._sperre(zustand)
            for pfad in ("/robots.txt", "/datenschutz", "/en/datenschutz",
                         DATEIEN[0], DATEIEN[1], DATEIEN[2],
                         "/en/impressum", "/konto-loeschen",
                         "/.well-known/security.txt"):
                with self.subTest(zustand=zustand, pfad=pfad):
                    self.assertIsNone(self._pruefen(pfad))
        self.assertEqual(self.buchungen, [])

    def test_gesperrte_adresse_bleibt_sonst_gesperrt(self):
        self._sperre()
        for pfad in SONDEN + ("/", "/en", "/shop", "/ads.txt", "/llms.txt",
                              "/odoo-scan-app/datenschutz", "/my"):
            with self.subTest(pfad=pfad):
                self.assertIsInstance(self._pruefen(pfad), HTTPException)

    def test_sonde_sperrt_weiterhin(self):
        for pfad in ("/.env", "/en/.env", "/wp-login.php", "/impressum.php",
                     "/web/static/../../.env", "/web/image/x.php"):
            self.buchungen.clear()
            with self.subTest(pfad=pfad):
                self.assertIsInstance(self._pruefen(pfad), HTTPException)
                self.assertEqual(len(self.buchungen), 1)
                self.assertEqual(self.buchungen[0][0], ADRESSE)

    def test_angriff_in_der_abfrage_hebt_die_ausnahme_auf(self):
        abfrage = b"id=1%20union%20select%20password%20from%20res_users"
        with patch(MODUL, _anfrage(self.env, abfrage, "/impressum")):
            self.assertFalse(self.http._rbl_rechtsweg_frei("/impressum"))
        self.assertIsInstance(
            self._pruefen("/impressum", abfrage), HTTPException)
        self.assertEqual(len(self.buchungen), 1)
        # eine gewoehnliche Abfrage stoert nicht
        self.assertIsNone(self._pruefen("/datenschutz", b"hl=en&utm_source=play"))

    # -- die eigentliche Ursache: Sprachvorsatz in der Seitenpruefung ----
    def test_uebersetzte_seite_gilt_als_vorhanden(self):
        if "website.page" not in self.env:
            self.skipTest("website is not installed")
        view = self.env["ir.ui.view"].create({
            "name": "t", "type": "qweb", "key": "web_rbl.t_rechtstest",
            "arch": "<t t-name='web_rbl.t_rechtstest'><div>x</div></t>"})
        self.env["website.page"].create({
            "url": "/rbltest-app/datenschutz", "view_id": view.id,
            "is_published": True})
        modul._SEITEN_CACHE.clear()
        with patch(MODUL, _anfrage(self.env)):
            for pfad in ("/rbltest-app/datenschutz", "/hr/rbltest-app/datenschutz",
                         "/en_US/rbltest-app/datenschutz"):
                with self.subTest(pfad=pfad):
                    self.assertEqual(RblHttp._rbl_muster(pfad)[0], "")
            for pfad in ("/hr/rbltest-nix/datenschutz", "/a/b/rbltest-app/datenschutz",
                         "/hr/legal/x"):
                with self.subTest(pfad=pfad):
                    self.assertEqual(
                        RblHttp._rbl_muster(pfad)[0], "pflichtseite_fehlt")

    def test_404_auf_rechtsseite_ist_kein_scannerzeichen(self):
        for pfad, erwartet in (("/konto-loeschen", True), ("/en/impressum", True),
                               ("/web/image/99999999", False), ("/backup", False)):
            with self.subTest(pfad=pfad), patch(
                    "odoo.addons.web_rbl.models.web_rbl_scanner.request",
                    _anfrage(self.env, b"", pfad)):
                self.assertEqual(self.http._rbl_rechtsseite_angefragt(), erwartet)
