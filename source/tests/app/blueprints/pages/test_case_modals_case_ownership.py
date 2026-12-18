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

"""The legacy case modals only show an object of the case they are opened
in.

`@ac_case_requires` checks the access to the case named by `cid`, while
the object comes from the path. The modals looked the object up by id
alone, so access to one case showed the asset, IOC, task, evidence, event
or note of any other case, and the asset modal its linked IOC ids.

No database: the view behind the access check is called, its lookups
patched.
"""

import importlib
from contextlib import ExitStack
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import MagicMock
from unittest.mock import patch

from app import app
from app.models.errors import ObjectNotFoundError


_CASE = 1
_OTHER_CASE = 2

# (module, view, lookup, attribute holding the object's case)
_MODALS = (
    ('case_assets_routes', 'asset_view_modal', 'get_asset', 'case_id'),
    ('case_assets_routes', 'case_comment_asset_modal', 'get_asset', 'case_id'),
    ('case_ioc_routes', 'case_view_ioc_modal', 'iocs_get', 'case_id'),
    ('case_ioc_routes', 'case_comment_ioc_modal', 'iocs_get', 'case_id'),
    ('case_tasks_routes', 'case_task_view_modal', 'get_task', 'task_case_id'),
    ('case_tasks_routes', 'case_comment_task_modal', 'get_task', 'task_case_id'),
    ('case_rfiles_routes', 'case_edit_rfile_modal', 'get_rfile', 'case_id'),
    ('case_rfiles_routes', 'case_comment_evidence_modal', 'get_rfile', 'case_id'),
    ('case_timeline_routes', 'event_view_modal', 'get_case_event', 'case_id'),
    ('case_timeline_routes', 'case_comment_modal', 'get_case_event', 'case_id'),
    ('case_notes_routes', 'case_comment_note_modal', 'get_note', 'note_case_id'),
)

_COMMENT_MODALS = tuple(modal for modal in _MODALS if 'comment' in modal[1])


def _module(name):
    return importlib.import_module(f'app.blueprints.pages.case.{name}')


def _object(case_attribute, case_identifier):
    return SimpleNamespace(**{case_attribute: case_identifier}, asset_name='a', ioc_value='i', task_title='t',
                           filename='f', event_title='e', note_title='n')


class TestCaseModalsCaseOwnership(TestCase):

    def setUp(self):
        self.stack = ExitStack()
        self.stack.enter_context(app.test_request_context())

    def tearDown(self):
        self.stack.close()

    def _open(self, module_name, view_name, lookup_name, found):
        module = _module(module_name)
        self.stack.enter_context(patch.object(module, lookup_name, **found))
        render = self.stack.enter_context(patch.object(module, 'render_template', return_value='modal'))
        view = getattr(module, view_name).__wrapped__
        return view(cur_id=7, caseid=_CASE, url_redir=False), render

    def test_should_refuse_an_object_of_another_case(self):
        for module_name, view_name, lookup_name, case_attribute in _MODALS:
            with self.subTest(view_name):
                found = {'return_value': _object(case_attribute, _OTHER_CASE)}
                response, render = self._open(module_name, view_name, lookup_name, found)
                self.assertEqual(400, response.status_code)
                render.assert_not_called()

    def test_should_refuse_a_missing_object(self):
        for module_name, view_name, lookup_name, _ in _MODALS:
            with self.subTest(view_name):
                if lookup_name == 'iocs_get':
                    found = {'side_effect': ObjectNotFoundError()}
                else:
                    found = {'return_value': None}
                response, render = self._open(module_name, view_name, lookup_name, found)
                self.assertEqual(400, response.status_code)
                render.assert_not_called()

    def test_comment_modals_should_show_an_object_of_the_case(self):
        for module_name, view_name, lookup_name, case_attribute in _COMMENT_MODALS:
            with self.subTest(view_name):
                found = {'return_value': _object(case_attribute, _CASE)}
                response, render = self._open(module_name, view_name, lookup_name, found)
                self.assertEqual('modal', response)
                render.assert_called_once()


class TestAssetModal(TestCase):

    def setUp(self):
        self.module = _module('case_assets_routes')
        self.stack = ExitStack()
        self.stack.enter_context(app.test_request_context())
        self.linked_iocs = self.stack.enter_context(
            patch.object(self.module, 'get_linked_iocs_id_from_asset', return_value=[(3,)]))
        self.case_iocs = self.stack.enter_context(patch.object(self.module, 'get_iocs', return_value=[]))
        self.render = self.stack.enter_context(patch.object(self.module, 'render_template', return_value='modal'))
        for name in ('AssetBasicForm', 'get_compromise_status_list', 'get_assets_types', 'get_analysis_status_list',
                     'get_case_assets_comments_count'):
            self.stack.enter_context(patch.object(self.module, name, MagicMock()))

    def tearDown(self):
        self.stack.close()

    def _open(self, asset):
        self.stack.enter_context(patch.object(self.module, 'get_asset', return_value=asset))
        return self.module.asset_view_modal.__wrapped__(cur_id=7, caseid=_CASE, url_redir=False)

    def test_should_not_read_the_iocs_linked_to_an_asset_of_another_case(self):
        self._open(_object('case_id', _OTHER_CASE))
        self.linked_iocs.assert_not_called()
        self.case_iocs.assert_not_called()

    def test_should_prefill_the_iocs_linked_to_an_asset_of_the_case(self):
        asset = _object('case_id', _CASE)
        asset.asset_description = asset.asset_info = asset.asset_ip = asset.asset_domain = asset.asset_tags = ''
        asset.custom_attributes = {}
        self.assertEqual('modal', self._open(asset))
        self.linked_iocs.assert_called_once_with(7)
        self.assertEqual([(3,)], self.render.call_args.kwargs['ioc_prefill'])


class TestTaskModal(TestCase):

    def test_should_not_read_the_assignees_of_a_task_of_another_case(self):
        module = _module('case_tasks_routes')
        with app.test_request_context(), \
                patch.object(module, 'get_task', return_value=_object('task_case_id', _OTHER_CASE)), \
                patch.object(module, 'get_task_assignees') as assignees:
            response = module.case_task_view_modal.__wrapped__(cur_id=7, caseid=_CASE, url_redir=False)
        self.assertEqual(400, response.status_code)
        assignees.assert_not_called()
