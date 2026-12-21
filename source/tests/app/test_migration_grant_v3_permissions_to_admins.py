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

"""Permission grants of migration 01e702e6c795 (op / schema probes mocked)."""

import importlib.util
from pathlib import Path
from unittest import TestCase
from unittest.mock import MagicMock
from unittest.mock import patch

from app.iris_engine.access_control.utils import ac_get_mask_full_permissions
from app.models.authorization import Permissions


_PATH = (Path(__file__).resolve().parents[2] / 'app' / 'alembic' / 'versions'
         / '01e702e6c795_grant_v3_permissions_to_admins.py')

# What the Administrators group of an IRIS 2.4.22 instance holds once every
# earlier migration has run.
_UPGRADED_ADMINISTRATORS = 0x1FE000FFF


def _load_migration():
    spec = importlib.util.spec_from_file_location('_migration_01e702e6c795', _PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _statements(op):
    return [' '.join(str(call.args[0]).split()) for call in op.execute.call_args_list]


class TestGrantV3PermissionsToAdminsMigration(TestCase):

    def setUp(self):
        self.migration = _load_migration()

    def test_bits_match_the_permission_model(self):
        expected = (
            Permissions.custom_dashboards_read, Permissions.custom_dashboards_write,
            Permissions.custom_dashboards_share,
            Permissions.war_rooms_read, Permissions.war_rooms_write, Permissions.war_rooms_create,
            Permissions.alert_clusters_read, Permissions.alert_clusters_write, Permissions.alert_clusters_delete,
            Permissions.cluster_rules_read, Permissions.cluster_rules_write,
            Permissions.investigation_flows_read, Permissions.investigation_flows_write,
        )
        for permission in expected:
            self.assertEqual(permission.value, getattr(self.migration, f'_PERM_{permission.name.upper()}'))
        mask = 0
        for permission in expected:
            mask |= permission.value
        self.assertEqual(mask, self.migration._PERMS)
        self.assertEqual(Permissions.server_administrator.value, self.migration._PERM_SERVER_ADMINISTRATOR)

    def test_upgraded_administrators_end_with_the_full_mask(self):
        self.assertEqual(ac_get_mask_full_permissions(), _UPGRADED_ADMINISTRATORS | self.migration._PERMS)

    def test_upgrade_grants_administrator_groups_only(self):
        op = MagicMock()
        with patch.object(self.migration, 'op', op), \
                patch.object(self.migration, '_has_table', return_value=True):
            self.migration.upgrade()
        self.assertEqual([
            f'UPDATE groups SET group_permissions = group_permissions | {self.migration._PERMS} '
            f'WHERE group_permissions & {Permissions.server_administrator.value} != 0'
        ], _statements(op))

    def test_upgrade_without_groups_table_touches_no_permission(self):
        op = MagicMock()
        with patch.object(self.migration, 'op', op), \
                patch.object(self.migration, '_has_table', return_value=False):
            self.migration.upgrade()
        op.execute.assert_not_called()

    def test_downgrade_leaves_the_permissions(self):
        op = MagicMock()
        with patch.object(self.migration, 'op', op), \
                patch.object(self.migration, '_has_table', return_value=True):
            self.migration.downgrade()
        op.execute.assert_not_called()
