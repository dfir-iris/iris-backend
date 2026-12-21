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

"""Reading the error-reporting settings at boot.

The post-init process imports the app before it migrates, so on a fresh
database the read runs before `server_settings` exists, and on one from
IRIS 2.4 before it has the v3 columns. That has to leave the reporter
off without logging an error: CI fails a run whose app log holds a
traceback, and every fresh install would show one.
"""

import logging
from decimal import Decimal
from unittest import TestCase
from unittest.mock import MagicMock
from unittest.mock import patch

from sqlalchemy.exc import OperationalError

from app import app
from app.iris_engine.observability.reporter import _read_settings
from app.iris_engine.observability.reporter import init_error_reporter_from_settings

_SETTINGS = 'app.business.server_settings'
_REPORTER = 'app.iris_engine.observability.reporter'


class TestReadSettings(TestCase):

    def setUp(self):
        self.is_migrated = patch(f'{_SETTINGS}.server_settings_is_migrated', return_value=True).start()
        self.get_srv_settings = patch(f'{_SETTINGS}.get_srv_settings').start()
        self.addCleanup(patch.stopall)

    def test_unmigrated_table_is_not_read(self):
        self.is_migrated.return_value = False

        self.assertIsNone(_read_settings(app))
        self.get_srv_settings.assert_not_called()

    def test_unmigrated_table_logs_no_error(self):
        self.is_migrated.return_value = False

        with self.assertLogs(_REPORTER, level=logging.DEBUG) as logs:
            _read_settings(app)

        self.assertEqual([logging.INFO], [record.levelno for record in logs.records])
        self.assertIsNone(logs.records[0].exc_info)

    def test_boot_on_an_unmigrated_database_leaves_the_reporter_off(self):
        self.is_migrated.return_value = False

        with patch(f'{_REPORTER}._do_init') as do_init, self.assertLogs(_REPORTER, level=logging.DEBUG) as logs:
            init_error_reporter_from_settings(app)

        self.assertIsNone(do_init.call_args.args[0])
        self.assertEqual([logging.INFO], [record.levelno for record in logs.records])

    def test_migrated_table_is_read(self):
        self.get_srv_settings.return_value = MagicMock(
            error_reporting_enabled=True,
            error_reporting_backend_dsn='ciphertext',
            error_reporting_frontend_dsn='https://key@reporter.example.test/2',
            error_reporting_environment='staging',
            error_reporting_sample_rate=Decimal('0.25'),
            error_reporting_include_user=False,
        )

        self.assertEqual({
            'enabled': True,
            'backend_dsn_ciphertext': 'ciphertext',
            'frontend_dsn': 'https://key@reporter.example.test/2',
            'environment': 'staging',
            'sample_rate': 0.25,
            'include_user': False,
        }, _read_settings(app))

    def test_unreachable_database_is_still_logged_as_an_error(self):
        self.is_migrated.side_effect = OperationalError('SELECT 1', {}, Exception('connection refused'))

        with self.assertLogs(_REPORTER, level=logging.ERROR) as logs:
            self.assertIsNone(_read_settings(app))

        self.assertIsNotNone(logs.records[0].exc_info)
