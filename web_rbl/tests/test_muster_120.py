# -*- coding: utf-8 -*-
"""Muster aus der Sicherheitsrunde 05.12.2026: sie treffen Sonden und nichts Harmloses."""
from odoo.tests.common import TransactionCase, tagged

from ..models.ir_http import IrHttp as RblHttp


@tagged("post_install", "-at_install")
class TestMuster120(TransactionCase):

    def _muster(self, pfad):
        return RblHttp._rbl_muster(pfad)

    def test_sperren(self):
        for pfad, name in (
            ("/\x00audio/\x00.env", "nullbyte"),
            ("/%00audio/foo", "nullbyte"),
            ("/webroot/index.php/_environment", "php_pfadinfo"),
            ("/phpinfo", "diagnosedatei"),
            ("/keyfile.json", "diagnosedatei"),
            ("/boaform/admin/formLogin", "geraeteexploit"),
            ("/ubnt/original_5.5.8/usr/bin/sh", "geraeteexploit"),
            ("/en/ubnt/TESTSDK/x.c", "geraeteexploit"),
        ):
            with self.subTest(pfad=pfad):
                got = self._muster(pfad)
                self.assertEqual(got[0], name)
                self.assertEqual(got[1], "sperren")

    def test_zaehlen(self):
        for pfad, name in (
            ("/backup", "verzeichnisraten"), ("/wordpress/", "verzeichnisraten"),
            ("/old", "verzeichnisraten"),
            ("/html_editor/shape/html_builder/Airy/M984.1", "formraten"),
        ):
            with self.subTest(pfad=pfad):
                got = self._muster(pfad)
                self.assertEqual(got, (name, "zaehlen"))

    def test_harmloses_bleibt_unberuehrt(self):
        for pfad in ("/shop/new-arrivals", "/blog/old-town", "/html_editor/shape/html_builder/Airy/09.svg",
                     "/shop/product/cat6-patchkabel-12", "/newsletter", "/backup-strategie", "/odoo-druck-und-scan"):
            with self.subTest(pfad=pfad):
                self.assertNotIn(self._muster(pfad)[0], (
                    "nullbyte", "php_pfadinfo", "diagnosedatei", "geraeteexploit", "verzeichnisraten", "formraten"))

    def test_wp_rest_abfrage(self):
        import re
        from ..models.ir_http import ABFRAGEMUSTER
        regel = dict((n, r) for n, _s, r in ABFRAGEMUSTER)["wp_rest_abfrage"]
        self.assertTrue(regel.search("rest_route=/wp/v2/users"))
        self.assertTrue(regel.search("a=1&rest_route=/wc/v3/orders"))
        self.assertFalse(regel.search("q=rest_route_info"))
