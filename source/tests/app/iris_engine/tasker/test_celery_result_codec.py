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

"""Regression tests for storing ``IIStatus`` task results as json.

Celery 5.7 made the database result backend honour ``result_serializer``
(json) instead of pickling every result. Module hooks, pipelines and the
updater return an ``IIStatus``, which json cannot encode on its own: every
one of those tasks ended up stored as a FAILURE carrying an
``EncodeError``, and the Dim tasks page showed them all as failed.
"""

import json
import os
import tempfile
from unittest import TestCase
from unittest.mock import patch

from celery import Celery
from celery.backends.database.models import TaskExtended
from iris_interface.IrisInterfaceStatus import IIStatus
from kombu.utils.json import dumps

from app.business.asynchronous_tasks import dim_tasks_get
from app.configuration import CeleryConfig
from app.iris_engine.tasker.celery import celery_result_loads


class _OrmLikeObject:
    """Stand-in for the merged SQLAlchemy objects modules put in ``data``."""


class TestIIStatusJsonCodec(TestCase):

    def test_round_trip_keeps_code_message_data_and_logs(self):
        status = IIStatus(code=0x2, message='Success', data={'version': 'v3.0.0'}, logs=['one', 'two'])

        decoded = celery_result_loads(dumps(status))

        self.assertIsInstance(decoded, IIStatus)
        self.assertTrue(decoded.is_success())
        self.assertEqual('Success', decoded.get_message())
        self.assertEqual({'version': 'v3.0.0'}, decoded.get_data())
        self.assertEqual(['one', 'two'], decoded.get_logs())

    def test_failure_code_survives(self):
        decoded = celery_result_loads(dumps(IIStatus(code=0xFF01, message='Unexpected result')))

        self.assertTrue(decoded.is_failure())

    def test_data_json_cannot_carry_is_dropped(self):
        status = IIStatus(code=0x2, message='Success', data=[_OrmLikeObject()], logs=['done'])

        decoded = celery_result_loads(dumps(status))

        self.assertIsNone(decoded.get_data())
        self.assertEqual(['done'], decoded.get_logs())

    def test_log_entries_json_cannot_carry_are_stringified(self):
        entry = _OrmLikeObject()
        status = IIStatus(code=0x2, message='Success', logs=['plain', entry])

        decoded = celery_result_loads(dumps(status))

        self.assertEqual(['plain', str(entry)], decoded.get_logs())

    def test_unknown_type_marker_is_refused(self):
        with self.assertRaises(ValueError):
            celery_result_loads(b'{"__type__": "os.system", "__value__": "id"}')


class TestIIStatusTaskResultStorage(TestCase):
    """Runs a task through Celery's tracer and database backend, configured
    like IRIS, against a throwaway SQLite file."""

    def setUp(self):
        self._directory = tempfile.TemporaryDirectory()
        self.addCleanup(self._directory.cleanup)
        url = f'sqlite:///{os.path.join(self._directory.name, "iris_tasks.db")}'

        self.app = Celery('iris_test', config_source=CeleryConfig)
        self.app.conf.update(
            broker_url='memory://',
            result_backend=f'db+{url}',
            task_always_eager=True,
            task_store_eager_result=True,
        )
        self.addCleanup(self.app.backend.session_manager.invalidate, url)

        @self.app.task(name='app.iris_engine.module_handler.task_hook_wrapper')
        def task_hook_wrapper(module_name, hook_name, init_user, caseid):
            return IIStatus(code=0x2, message='Success', data=[_OrmLikeObject()], logs=['hook ran'])

        self.task_hook_wrapper = task_hook_wrapper

    def _stored_row(self, task_id):
        session = self.app.backend.ResultSession()
        self.addCleanup(session.close)
        return session.query(TaskExtended).filter(TaskExtended.task_id == task_id).one()

    def test_iistatus_result_is_stored_as_a_success(self):
        result = self.task_hook_wrapper.delay(module_name='IrisVT', hook_name='on_postload_ioc_create',
                                              init_user='alice', caseid=7)

        row = self._stored_row(result.id)

        self.assertEqual('SUCCESS', row.status)
        self.assertEqual('iris_iistatus', json.loads(row.result)['__type__'])

    def test_stored_iistatus_reads_back_through_celery(self):
        result = self.task_hook_wrapper.delay(module_name='IrisVT', hook_name='on_postload_ioc_create',
                                              init_user='alice', caseid=7)

        status = self.app.AsyncResult(result.id).result

        self.assertIsInstance(status, IIStatus)
        self.assertEqual(['hook ran'], status.get_logs())

    def test_dim_task_details_read_the_stored_row(self):
        result = self.task_hook_wrapper.delay(module_name='IrisVT', hook_name='on_postload_ioc_create',
                                              init_user='alice', caseid=7)
        row = self._stored_row(result.id)

        with patch('app.business.asynchronous_tasks.get_asynchronous_task_by_id', return_value=row):
            details = dim_tasks_get(result.id)

        self.assertEqual('Success', details['Success'])
        self.assertEqual(['hook ran'], details['Logs'])
        self.assertEqual('IrisVT', details['Module name'])
        self.assertEqual('alice', details['User'])
        self.assertEqual(7, details['Case ID'])
