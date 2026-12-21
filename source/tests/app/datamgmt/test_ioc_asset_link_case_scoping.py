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

"""An asset is only linked to, and shown with, the IOCs of its own case.

The links between assets and IOCs were written from the ids the client
sent (an asset's `ioc_links`, an event's `event_sync_iocs_assets`) and
read back by asset id alone. A user with write access to one case could
link one of its assets to an IOC of any other case, of any customer, and
read that IOC's value, type and description through the asset: in the
case report (`export_case_assets_json`), the legacy asset view
(`get_linked_iocs_finfo_from_asset`) and the asset modal
(`get_linked_iocs_id_from_asset`). Reported by Heesoo Han.

No database: the queries are captured when they run and compiled with
their values.
"""

from contextlib import ExitStack
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import Query

from app import app
from app.db import db
from app.datamgmt.case.case_assets_db import get_case_asset_ids
from app.datamgmt.case.case_assets_db import get_linked_iocs_finfo_from_asset
from app.datamgmt.case.case_assets_db import get_linked_iocs_id_from_asset
from app.datamgmt.case.case_assets_db import set_ioc_links
from app.datamgmt.case.case_events_db import update_event_assets
from app.datamgmt.case.case_iocs_db import get_case_ioc_ids
from app.datamgmt.reporter.report_db import export_case_assets_json
from app.models.models import IocAssetLink


def _sql(query):
    """The query's SQL with its values, on one line."""
    compiled = query.statement.compile(dialect=postgresql.dialect(), compile_kwargs={'literal_binds': True})
    return ' '.join(str(compiled).split())


class _Row(SimpleNamespace):

    def _asdict(self):
        return dict(vars(self))


class _QueriesTestCase(TestCase):
    """Runs the code under test with each `Query.all` answered by
    `_rows(sql)`, `Query.first` finding nothing and the session patched
    out. The SQL of the queries run is in `self.queries`."""

    def setUp(self):
        self.queries = []
        self.deleted = []
        self.stack = ExitStack()
        self.stack.enter_context(app.app_context())
        self.stack.enter_context(patch.object(Query, 'all', autospec=True, side_effect=self._all))
        self.stack.enter_context(patch.object(Query, 'first', autospec=True, return_value=None))
        self.stack.enter_context(patch.object(Query, 'delete', autospec=True, side_effect=self._delete))
        self.added = []
        self.stack.enter_context(patch.object(db.session, 'add', side_effect=self.added.append))
        self.commit = self.stack.enter_context(patch.object(db.session, 'commit'))
        self.stack.enter_context(patch.object(db.session, 'rollback'))

    def tearDown(self):
        self.stack.close()

    def _all(self, query):
        sql = _sql(query)
        self.queries.append(sql)
        return self._rows(sql)

    def _delete(self, query, *_args, **_kwargs):
        # The SQL of the rows the query would delete
        self.deleted.append(_sql(query))
        return 0

    def _rows(self, _sql_text):
        return []

    def _links(self):
        return [(link.asset_id, link.ioc_id) for link in self.added if isinstance(link, IocAssetLink)]


class TestSetIocLinks(_QueriesTestCase):

    def _rows(self, sql_text):
        if sql_text.startswith('SELECT ioc.ioc_id FROM ioc JOIN case_assets'):
            return [_Row(ioc_id=1)]
        return []

    def test_should_only_look_for_the_iocs_in_the_case_of_the_asset(self):
        set_ioc_links([1, 2], 5)
        self.assertEqual(1, len(self.queries))
        self.assertIn('JOIN case_assets ON case_assets.case_id = ioc.case_id', self.queries[0])
        self.assertIn('case_assets.asset_id = 5', self.queries[0])
        self.assertIn('ioc.ioc_id IN (1, 2)', self.queries[0])

    def test_should_only_link_the_iocs_in_the_case_of_the_asset(self):
        # IOC 2 is in another case, or does not exist: either way it is
        # left out, without an error that would tell the two apart
        self.assertEqual((False, ''), set_ioc_links([1, 2], 5))
        self.assertEqual([(5, 1)], self._links())

    def test_should_ask_for_each_ioc_once(self):
        set_ioc_links([2, 1, 2], 5)
        self.assertIn('ioc.ioc_id IN (1, 2)', self.queries[0])

    def test_should_replace_the_links_of_the_asset(self):
        set_ioc_links([1], 5)
        self.assertEqual(1, len(self.deleted))
        self.assertTrue(self.deleted[0].endswith('FROM ioc_asset_link WHERE ioc_asset_link.asset_id = 5'))
        self.commit.assert_called_once()

    def test_should_remove_the_links_without_a_query_when_the_list_is_empty(self):
        self.assertEqual((False, ''), set_ioc_links([], 5))
        self.assertEqual([], self.queries)
        self.assertEqual([], self._links())
        self.assertEqual(1, len(self.deleted))
        self.commit.assert_called_once()

    def test_should_leave_the_links_alone_without_a_list(self):
        self.assertEqual((False, 'Empty IOC list'), set_ioc_links(None, 5))
        self.assertEqual([], self.deleted)


class TestUpdateEventAssetsSync(_QueriesTestCase):

    def _rows(self, sql_text):
        if 'FROM case_assets' in sql_text:
            return [_Row(asset_id=5)]
        if 'FROM ioc ' in sql_text:
            return [_Row(ioc_id=1)]
        return []

    def _ioc_queries(self):
        return [sql_text for sql_text in self.queries if 'FROM ioc ' in sql_text]

    def test_sync_should_only_look_for_the_iocs_of_the_case(self):
        update_event_assets(9, 3, [5], [1, 2], True, roles={})
        self.assertEqual(1, len(self._ioc_queries()))
        self.assertIn('ioc.ioc_id IN (1, 2)', self._ioc_queries()[0])
        self.assertIn('ioc.case_id = 3', self._ioc_queries()[0])

    def test_sync_should_only_link_the_iocs_of_the_case(self):
        self.assertEqual((True, ''), update_event_assets(9, 3, [5], [1, 2], True, roles={}))
        self.assertEqual([(5, 1)], self._links())

    def test_should_not_link_anything_without_sync(self):
        update_event_assets(9, 3, [5], [1, 2], False, roles={})
        self.assertEqual([], self._ioc_queries())
        self.assertEqual([], self._links())

    def test_sync_should_read_the_links_already_there_in_one_query(self):
        update_event_assets(9, 3, [5], [1, 2], True, roles={})
        link_queries = [sql_text for sql_text in self.queries if 'FROM ioc_asset_link' in sql_text]
        self.assertEqual(1, len(link_queries))
        self.assertIn('ioc_asset_link.asset_id IN (5)', link_queries[0])
        self.assertIn('ioc_asset_link.ioc_id IN (1)', link_queries[0])

    def test_sync_should_not_link_again_an_asset_and_ioc_already_linked(self):
        rows = self._rows
        self._rows = lambda sql_text: ([_Row(asset_id=5, ioc_id=1)] if 'FROM ioc_asset_link' in sql_text
                                       else rows(sql_text))
        self.assertEqual((True, ''), update_event_assets(9, 3, [5], [1], True, roles={}))
        self.assertEqual([], self._links())

    def test_sync_without_iocs_should_not_look_for_any(self):
        update_event_assets(9, 3, [5], [], True, roles={})
        self.assertEqual([], self._ioc_queries())
        self.assertEqual([], self._links())


class TestIdsOfTheCase(_QueriesTestCase):
    """The ids an asset or event links to are looked up among those of
    its case, in one query on the ids sent."""

    def _rows(self, sql_text):
        if sql_text.startswith('SELECT ioc.ioc_id'):
            return [_Row(ioc_id=1)]
        return [_Row(asset_id=5)]

    def test_the_iocs_should_be_looked_up_in_the_case_by_their_ids(self):
        self.assertEqual({1}, get_case_ioc_ids(3, [1, 2]))
        self.assertEqual(1, len(self.queries))
        self.assertIn('ioc.case_id = 3', self.queries[0])
        self.assertIn('ioc.ioc_id IN (1, 2)', self.queries[0])

    def test_the_assets_should_be_looked_up_in_the_case_by_their_ids(self):
        self.assertEqual({5}, get_case_asset_ids(3, [5, 6]))
        self.assertEqual(1, len(self.queries))
        self.assertIn('case_assets.case_id = 3', self.queries[0])
        self.assertIn('case_assets.asset_id IN (5, 6)', self.queries[0])

    def test_no_ids_should_need_no_query(self):
        self.assertEqual(set(), get_case_ioc_ids(3, []))
        self.assertEqual(set(), get_case_asset_ids(3, []))
        self.assertEqual([], self.queries)


class TestLinkedIocsOfAnAsset(_QueriesTestCase):

    def test_the_ids_should_be_those_of_iocs_in_the_case_of_the_asset(self):
        get_linked_iocs_id_from_asset(5)
        self.assertIn('JOIN case_assets ON case_assets.asset_id = ioc_asset_link.asset_id', self.queries[0])
        self.assertIn('ioc_asset_link.asset_id = 5', self.queries[0])
        self.assertIn('ioc.case_id = case_assets.case_id', self.queries[0])

    def test_the_details_should_be_those_of_iocs_in_the_case_of_the_asset(self):
        get_linked_iocs_finfo_from_asset(5)
        self.assertIn('ioc_asset_link.asset_id = 5', self.queries[0])
        self.assertIn('ioc_asset_link.asset_id = case_assets.asset_id', self.queries[0])
        self.assertIn('ioc.case_id = case_assets.case_id', self.queries[0])


class TestReportAssets(_QueriesTestCase):

    def _rows(self, sql_text):
        if 'FROM ioc_asset_link' in sql_text:
            return [_Row(ioc_value='8.8.8.8', type_name='ip-dst', ioc_description='')]
        return [_Row(asset_id=5, asset_description='', asset_compromise_status_id=None)]

    def test_the_iocs_of_an_asset_should_be_those_of_the_case_reported(self):
        assets = export_case_assets_json(3)
        ioc_query = self.queries[1]
        self.assertIn('FROM ioc_asset_link', ioc_query)
        self.assertIn('ioc_asset_link.asset_id = 5', ioc_query)
        self.assertIn('ioc.case_id = 3', ioc_query)
        self.assertEqual(['8.8.8.8'], [ioc['ioc_value'] for ioc in assets[0]['asset_ioc']])
