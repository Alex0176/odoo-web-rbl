# -*- coding: utf-8 -*-
"""Eine vorhandene, veroeffentlichte Pflichtseite loest pflichtseite_fehlt nicht aus."""
from types import SimpleNamespace
from unittest.mock import patch

from odoo.tests.common import TransactionCase, tagged

from ..models import ir_http as modul
from ..models.ir_http import IrHttp as RblHttp

MODUL = "odoo.addons.web_rbl.models.ir_http.request"


@tagged("post_install", "-at_install")
class TestPflichtseiteVorhanden(TransactionCase):

    def setUp(self):
        super().setUp()
        modul._SEITEN_CACHE.clear()

    def _muster(self, pfad):
        with patch(MODUL, SimpleNamespace(env=self.env)):
            return RblHttp._rbl_muster(pfad)[0]

    def test_vorhandene_seite_zaehlt_nicht(self):
        if "website.page" not in self.env:
            self.skipTest("website is not installed")  # web_rbl does not depend on website
        view = self.env["ir.ui.view"].create({
            "name": "t", "type": "qweb", "key": "web_rbl.t_impressum_test",
            "arch": "<t t-name='web_rbl.t_impressum_test'><div>x</div></t>"})
        self.env["website.page"].create({
            "url": "/impressum", "view_id": view.id, "is_published": True})
        modul._SEITEN_CACHE.clear()
        self.assertEqual(self._muster("/impressum"), "")

    def test_fehlende_seite_zaehlt(self):
        self.assertEqual(self._muster("/legal/x/"), "pflichtseite_fehlt")

    def test_ohne_anfrage_wie_bisher(self):
        with patch(MODUL, None):
            self.assertEqual(RblHttp._rbl_muster("/impressum")[0], "pflichtseite_fehlt")
