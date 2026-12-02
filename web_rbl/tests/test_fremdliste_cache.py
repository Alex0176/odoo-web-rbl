# Copyright 2026 Biricon IT Services GmbH
# License AGPL-3.0 or later (http://www.gnu.org/licenses/agpl).
from unittest.mock import patch

from odoo.tests import TransactionCase, tagged

from ..models import web_rbl_fremdliste


@tagged("post_install", "-at_install")
class TestFremdlisteCache(TransactionCase):
    def setUp(self):
        super().setUp()
        web_rbl_fremdliste._FREMD_CACHE.pop(self.env.cr.dbname, None)

    def test_registry_clear_does_not_rebuild(self):
        """Leeren des ormcache (irgendein Vorgang tut es laufend) darf den Aufbau nicht ausloesen."""
        Fremd = self.env["web.rbl.fremdliste"]
        calls = []
        real = type(Fremd)._bereiche_bauen

        def counting(self_):
            calls.append(1)
            return real(self_)

        with patch.object(type(Fremd), "_bereiche_bauen", counting):
            Fremd._bereiche()
            for _i in range(5):
                self.env.registry.clear_cache()
                Fremd._bereiche()
                Fremd.stufe_fuer("203.0.113.5")
        self.assertEqual(len(calls), 1)

    def test_explicit_clear_rebuilds_once_and_serves_old_state_meanwhile(self):
        Fremd = self.env["web.rbl.fremdliste"]
        calls = []
        real = type(Fremd)._bereiche_bauen

        def counting(self_):
            calls.append(1)
            return real(self_)

        with patch.object(type(Fremd), "_bereiche_bauen", counting):
            Fremd._bereiche()
            Fremd._bereiche_leeren()
            Fremd._bereiche()
            Fremd._bereiche()
        self.assertEqual(len(calls), 2)
        # another thread is building: the old state is delivered instead of waiting
        Fremd._bereiche_leeren()
        old = web_rbl_fremdliste._FREMD_CACHE[self.env.cr.dbname][1]
        self.assertTrue(web_rbl_fremdliste._FREMD_SPERRE.acquire(blocking=False))
        try:
            self.assertIs(Fremd._bereiche(), old)
        finally:
            web_rbl_fremdliste._FREMD_SPERRE.release()
