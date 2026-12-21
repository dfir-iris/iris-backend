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

"""Permission bits moved by migration 94d58a0f89cb (op / schema probes
mocked, its statements run on an in-memory SQLite groups table)."""

import importlib.util
import sqlite3
from pathlib import Path
from unittest import TestCase
from unittest.mock import MagicMock
from unittest.mock import patch

from app.models.authorization import Permissions


_PATH = (Path(__file__).resolve().parents[2] / 'app' / 'alembic' / 'versions'
         / '94d58a0f89cb_move_iris_2_4_dashboard_permissions.py')

# The bits of IRIS 2.4.25 to 2.4.29.
_STANDARD_USER = 0x1
_STATISTICS_READ = 0x1000
_CUSTOM_DASHBOARDS_READ = 0x2000
_CUSTOM_DASHBOARDS_WRITE = 0x4000
_CUSTOM_DASHBOARDS_SHARE = 0x8000
_ADMINISTRATORS = 0xFFFF
_ANALYSTS = 0x46D


def _load_migration():
    spec = importlib.util.spec_from_file_location('_migration_94d58a0f89cb', _PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _statements(op):
    return [str(call.args[0]) for call in op.execute.call_args_list]


def _run(statements, masks):
    connection = sqlite3.connect(':memory:')
    connection.execute('CREATE TABLE groups (group_id INTEGER PRIMARY KEY, group_permissions INTEGER NOT NULL)')
    connection.executemany('INSERT INTO groups (group_permissions) VALUES (?)', [(mask,) for mask in masks])
    for statement in statements:
        connection.execute(statement)
    return [row[0] for row in connection.execute('SELECT group_permissions FROM groups ORDER BY group_id')]


class TestMoveIris24DashboardPermissionsMigration(TestCase):

    def setUp(self):
        self.migration = _load_migration()

    def _upgrade(self, has_table=True, has_is_system=False):
        op = MagicMock()
        with patch.object(self.migration, 'op', op), \
                patch.object(self.migration, '_has_table', return_value=has_table), \
                patch.object(self.migration, '_table_has_column', return_value=has_is_system):
            self.migration.upgrade()
        return _statements(op)

    def _downgrade(self, has_table=True):
        op = MagicMock()
        with patch.object(self.migration, 'op', op), \
                patch.object(self.migration, '_has_table', return_value=has_table), \
                patch.object(self.migration, '_table_has_column', return_value=False):
            self.migration.downgrade()
        return _statements(op)

    def test_bits_match_the_permission_model(self):
        self.assertEqual(Permissions.custom_dashboards_read.value, self.migration._PERM_CUSTOM_DASHBOARDS_READ)
        self.assertEqual(Permissions.custom_dashboards_write.value, self.migration._PERM_CUSTOM_DASHBOARDS_WRITE)
        self.assertEqual(Permissions.custom_dashboards_share.value, self.migration._PERM_CUSTOM_DASHBOARDS_SHARE)
        self.assertEqual(Permissions.war_rooms_read.value, self.migration._PERM_WAR_ROOMS_READ)

    def test_upgrade_gives_each_group_the_dashboard_permissions_it_had(self):
        masks = [
            _STANDARD_USER | _STATISTICS_READ,
            _STANDARD_USER | _CUSTOM_DASHBOARDS_READ,
            _STANDARD_USER | _STATISTICS_READ | _CUSTOM_DASHBOARDS_READ | _CUSTOM_DASHBOARDS_WRITE,
            _STANDARD_USER | _CUSTOM_DASHBOARDS_READ | _CUSTOM_DASHBOARDS_SHARE,
            _STANDARD_USER | _CUSTOM_DASHBOARDS_SHARE,
            _ADMINISTRATORS,
        ]
        read = Permissions.custom_dashboards_read.value
        write = Permissions.custom_dashboards_write.value
        share = Permissions.custom_dashboards_share.value
        self.assertEqual([
            _STANDARD_USER | read,
            _STANDARD_USER | read,
            _STANDARD_USER | read | write,
            _STANDARD_USER | read | share,
            _STANDARD_USER | share,
            0xFFF | read | write | share,
        ], _run(self._upgrade(), masks))

    def test_upgrade_grants_no_war_room(self):
        moved = _run(self._upgrade(), [_ADMINISTRATORS, _STANDARD_USER | _CUSTOM_DASHBOARDS_SHARE])
        for mask in moved:
            self.assertEqual(0, mask & Permissions.war_rooms_read.value)

    def test_upgrade_leaves_groups_without_dashboard_permissions_alone(self):
        self.assertEqual([0xFFF, _ANALYSTS], _run(self._upgrade(), [0xFFF, _ANALYSTS]))

    def test_upgrade_does_nothing_on_a_fresh_install(self):
        # db.create_all() has just created custom_dashboard with is_system,
        # and fcc375ed37d1 seeded the v3 masks.
        self.assertEqual([], self._upgrade(has_is_system=True))

    def test_upgrade_does_nothing_on_iris_2_4_24_or_earlier(self):
        self.assertEqual([], self._upgrade(has_table=False))

    def test_downgrade_restores_the_iris_2_4_bits(self):
        masks = [
            _STANDARD_USER | _STATISTICS_READ | _CUSTOM_DASHBOARDS_READ,
            _STANDARD_USER | _STATISTICS_READ | _CUSTOM_DASHBOARDS_READ | _CUSTOM_DASHBOARDS_WRITE,
            _STANDARD_USER | _STATISTICS_READ | _CUSTOM_DASHBOARDS_READ | _CUSTOM_DASHBOARDS_SHARE,
            _ADMINISTRATORS,
            _ANALYSTS,
        ]
        self.assertEqual(masks, _run(self._upgrade() + self._downgrade(), masks))

    def test_downgrade_drops_war_rooms_read(self):
        read = Permissions.custom_dashboards_read.value
        war_rooms_read = Permissions.war_rooms_read.value
        self.assertEqual(
            [_STANDARD_USER | _STATISTICS_READ | _CUSTOM_DASHBOARDS_READ, _STANDARD_USER],
            _run(self._downgrade(), [_STANDARD_USER | read | war_rooms_read, _STANDARD_USER | war_rooms_read]))

    def test_downgrade_runs_once_the_dashboard_tables_are_gone(self):
        # c7f1e2a4d810's downgrade has dropped custom_dashboard by then.
        op = MagicMock()
        with patch.object(self.migration, 'op', op), \
                patch.object(self.migration, '_has_table', side_effect=lambda name: name == 'groups'):
            self.migration.downgrade()
        self.assertEqual(1, len(_statements(op)))

    def test_downgrade_without_groups_table_touches_no_permission(self):
        self.assertEqual([], self._downgrade(has_table=False))
