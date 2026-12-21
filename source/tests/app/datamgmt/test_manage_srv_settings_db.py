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

"""`server_settings_is_migrated` tells a fresh or IRIS 2.4 database apart
from a migrated one by asking the catalog, without reading the table."""

from unittest import TestCase
from unittest.mock import MagicMock
from unittest.mock import patch

from app import app
from app.datamgmt.manage.manage_srv_settings_db import server_settings_is_migrated
from app.models.models import ServerSettings

_MODULE = 'app.datamgmt.manage.manage_srv_settings_db'
_COLUMNS = [column.name for column in ServerSettings.__table__.columns]


class TestServerSettingsIsMigrated(TestCase):

    def setUp(self):
        context = app.app_context()
        context.push()
        self.addCleanup(context.pop)

        self.inspector = MagicMock()
        self.inspector.has_table.return_value = True
        self.inspector.get_columns.return_value = [{'name': name} for name in _COLUMNS]
        inspect = patch(f'{_MODULE}.inspect', return_value=self.inspector)
        inspect.start()
        self.addCleanup(inspect.stop)

    def test_fresh_database_is_not_migrated(self):
        self.inspector.has_table.return_value = False

        self.assertFalse(server_settings_is_migrated())

    def test_iris_2_4_table_is_not_migrated(self):
        self.assertIn('error_reporting_enabled', _COLUMNS)
        self.inspector.get_columns.return_value = [
            {'name': name} for name in _COLUMNS if name != 'error_reporting_enabled'
        ]

        self.assertFalse(server_settings_is_migrated())

    def test_table_with_every_mapped_column_is_migrated(self):
        self.assertTrue(server_settings_is_migrated())

    def test_extra_columns_do_not_matter(self):
        self.inspector.get_columns.return_value.append({'name': 'dropped_by_a_later_revision'})

        self.assertTrue(server_settings_is_migrated())

    def test_looks_up_the_server_settings_table(self):
        server_settings_is_migrated()

        self.inspector.has_table.assert_called_once_with('server_settings')
        self.inspector.get_columns.assert_called_once_with('server_settings')
