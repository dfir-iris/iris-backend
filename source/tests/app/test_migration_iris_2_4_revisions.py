#  IRIS Source Code
#  Copyright (C) 2026 - DFIR-IRIS
#  contact@dfir-iris.org
#
#  This program is free software; you can redistribute it and/or
#  modify it under the terms of the GNU Lesser General Public
#  License as published by the Free Software Foundation; either
#  version 3 of the License, or (at your option) any later version.
#
#  This program is distributed in the hope that it will be useful,
#  but WITHOUT ANY WARRANTY; without even the implied warranty of
#  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
#  Lesser General Public License for more details.
#
#  You should have received a copy of the GNU Lesser General Public License
#  along with this program; if not, write to the Free Software Foundation,
#  Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.

"""The revision graph upgrades every database IRIS 2.4 leaves behind."""

from pathlib import Path
from unittest import TestCase

from alembic.script import ScriptDirectory


_ALEMBIC = Path(__file__).resolve().parents[2] / 'app' / 'alembic'

# The revision the database of each IRIS 2.4 release is stamped with.
_IRIS_2_4_22_TO_2_4_24 = 'd5a720d1b99b'
_IRIS_2_4_25_TO_2_4_29 = 'e5d79b8c4a55'

_MOVE_IRIS_2_4_DASHBOARD_PERMISSIONS = '94d58a0f89cb'


def _upgrades_from(script, revision):
    return [upgrade.revision for upgrade in script.iterate_revisions(script.get_current_head(), revision)]


class TestIris24Revisions(TestCase):

    def setUp(self):
        self.script = ScriptDirectory(str(_ALEMBIC))

    def test_graph_has_a_single_head(self):
        self.assertEqual(1, len(self.script.get_heads()))

    def test_iris_2_4_29_database_upgrades_to_the_head(self):
        self.assertEqual('d5a720d1b99b', self.script.get_revision(_IRIS_2_4_25_TO_2_4_29).down_revision)
        self.assertIn(_MOVE_IRIS_2_4_DASHBOARD_PERMISSIONS, _upgrades_from(self.script, _IRIS_2_4_25_TO_2_4_29))

    def test_iris_2_4_22_database_upgrades_through_the_2_4_29_revisions(self):
        upgrades = _upgrades_from(self.script, _IRIS_2_4_22_TO_2_4_24)
        self.assertIn(_IRIS_2_4_25_TO_2_4_29, upgrades)
        self.assertIn(_MOVE_IRIS_2_4_DASHBOARD_PERMISSIONS, upgrades)

    def test_dashboard_permissions_move_before_the_dashboard_tables_are_reconciled(self):
        upgrades = _upgrades_from(self.script, _IRIS_2_4_25_TO_2_4_29)
        # iterate_revisions walks down from the head.
        self.assertLess(upgrades.index('c7f1e2a4d810'), upgrades.index(_MOVE_IRIS_2_4_DASHBOARD_PERMISSIONS))
