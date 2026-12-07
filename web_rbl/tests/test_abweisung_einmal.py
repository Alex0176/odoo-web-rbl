# -*- coding: utf-8 -*-
"""Die Fehlerseite einer abgewiesenen Anfrage darf nicht erneut abgewiesen werden."""
from types import SimpleNamespace
from unittest.mock import patch

from werkzeug.exceptions import Forbidden

from odoo.tests.common import TransactionCase, tagged

from ..models.ir_http import IrHttp as RblHttp

MODUL = "odoo.addons.web_rbl.models.ir_http.request"


def _match_dieses_moduls(http, pfad):
    """Nur ``_match`` DIESES Moduls aufrufen; andere Module der Kette brauchen eine echte Anfrage."""
    return RblHttp._match.__func__(http, pfad)


def _anfrage(geschlossen=False):
    return SimpleNamespace(env=SimpleNamespace(cr=SimpleNamespace(closed=geschlossen)))


@tagged("post_install", "-at_install")
class TestAbweisungEinmal(TransactionCase):

    def setUp(self):
        super().setUp()
        self.http = self.env.registry["ir.http"]

    def test_abgewiesen_wird_gemerkt(self):
        req = _anfrage()
        with patch(MODUL, req):
            self.assertFalse(self.http._rbl_schon_abgewiesen())
            self.http._rbl_abweisung_merken()
            self.assertTrue(self.http._rbl_schon_abgewiesen())

    def test_geschlossener_cursor_gilt_als_abgewiesen(self):
        with patch(MODUL, _anfrage(geschlossen=True)):
            self.assertTrue(self.http._rbl_schon_abgewiesen())

    def test_ohne_anfrage_kein_fehler(self):
        # kein request-Kontext (Cron, Shell): nie eine Ausnahme, nie "abgewiesen"
        self.assertFalse(self.http._rbl_schon_abgewiesen())
        self.http._rbl_abweisung_merken()

    def test_pruefung_nur_einmal_nach_abweisung(self):
        req = _anfrage()
        aufrufe = []

        def sperren(cls, pfad):
            aufrufe.append(pfad)
            return Forbidden()

        with patch(MODUL, req), patch.object(self.http, "_rbl_pruefen", classmethod(sperren)):
            with self.assertRaises(Forbidden):
                _match_dieses_moduls(self.http, "/wp-login.php")
            # Fehlerseite: zweiter Aufruf darf NICHT mehr Forbidden werfen und nicht mehr prüfen
            try:
                _match_dieses_moduls(self.http, "/wp-login.php")
            except Forbidden:
                self.fail("zweiter _match-Aufruf hat erneut abgewiesen")
            except Exception:  # noqa: BLE001  (Wegfindung selbst: NotFound u. a. ist ok)
                pass
        self.assertEqual(len(aufrufe), 1)

    def test_ohne_abweisung_wird_weiter_geprueft(self):
        req = _anfrage()
        aufrufe = []

        def frei(cls, pfad):
            aufrufe.append(pfad)
            return None

        with patch(MODUL, req), patch.object(self.http, "_rbl_pruefen", classmethod(frei)):
            for _ in range(2):
                try:
                    _match_dieses_moduls(self.http, "/unbekannt-xyz")
                except Exception:  # noqa: BLE001
                    pass
        self.assertEqual(len(aufrufe), 2)


@tagged("post_install", "-at_install")
class TestFehlerseiteOhnePruefung(TransactionCase):
    """Waehrend eine Fehlerseite gebaut wird, prueft ``_match`` nicht mehr."""

    def test_fehlerbehandlung_merkt_die_anfrage(self):
        http = self.env.registry["ir.http"]
        anfrage = _anfrage()
        eltern = http.__mro__[http.__mro__.index(RblHttp) + 1]
        with patch(MODUL, anfrage), \
                patch.object(RblHttp, "_rbl_anmeldefehler_pruefen", classmethod(lambda cls, e: None)), \
                patch.object(eltern, "_handle_error", classmethod(lambda cls, e: "seite"), create=True):
            self.assertFalse(http._rbl_schon_abgewiesen())
            self.assertEqual(RblHttp._handle_error.__func__(http, Forbidden()), "seite")
            self.assertTrue(http._rbl_schon_abgewiesen())
            with patch.object(RblHttp, "_rbl_pruefen", classmethod(lambda cls, p: Forbidden())), \
                    patch.object(eltern, "_match", classmethod(lambda cls, p: "weg"), create=True):
                self.assertEqual(_match_dieses_moduls(http, "/tr/irgendwas"), "weg")
