#  IRIS Source Code
#  Copyright (C) 2026 - DFIR-IRIS
#  contact@dfir-iris.org

"""Unit tests for the pure helper functions in datamgmt/alerts/alerts_db.py."""

import datetime
import uuid
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import Query

from app import app
from app.datamgmt.alerts.alerts_db import _case_iocs_by_key
from app.datamgmt.alerts.alerts_db import _copy_of
from app.datamgmt.alerts.alerts_db import _import_alert_asset
from app.datamgmt.alerts.alerts_db import _import_alert_ioc
from app.datamgmt.alerts.alerts_db import _new_case_tag_titles
from app.datamgmt.alerts.alerts_db import _parse_case_tags
from app.datamgmt.alerts.alerts_db import _parse_inclusive_date_range
from app.datamgmt.alerts.alerts_db import _selected
from app.models.assets import CaseAssets
from app.models.iocs import Ioc
from app.models.models import IocAssetLink


class TestParseInclusiveDateRange(TestCase):

    def test_none_start_returns_none_none(self):
        start, end = _parse_inclusive_date_range(None, '2026-01-15')
        self.assertIsNone(start)
        self.assertIsNone(end)

    def test_none_end_returns_none_none(self):
        start, end = _parse_inclusive_date_range('2026-01-01', None)
        self.assertIsNone(start)
        self.assertIsNone(end)

    def test_both_none_returns_none_none(self):
        start, end = _parse_inclusive_date_range(None, None)
        self.assertIsNone(start)
        self.assertIsNone(end)

    def test_invalid_start_returns_none_none(self):
        start, end = _parse_inclusive_date_range('not-a-date', '2026-01-15')
        self.assertIsNone(start)
        self.assertIsNone(end)

    def test_invalid_end_returns_none_none(self):
        start, end = _parse_inclusive_date_range('2026-01-01', 'garbage')
        self.assertIsNone(start)
        self.assertIsNone(end)

    def test_date_only_end_extended_to_end_of_day(self):
        _, end = _parse_inclusive_date_range('2026-01-01', '2026-01-15')
        self.assertIsNotNone(end)
        self.assertEqual(23, end.hour)
        self.assertEqual(59, end.minute)
        self.assertEqual(59, end.second)
        self.assertEqual(999999, end.microsecond)

    def test_datetime_end_not_extended(self):
        _, end = _parse_inclusive_date_range('2026-01-01T00:00:00', '2026-01-15T12:30:00')
        self.assertIsNotNone(end)
        self.assertEqual(12, end.hour)
        self.assertEqual(30, end.minute)
        self.assertEqual(0, end.second)

    def test_valid_dates_returned_as_datetimes(self):
        start, end = _parse_inclusive_date_range('2026-01-01', '2026-03-31')
        self.assertIsInstance(start, datetime.datetime)
        self.assertIsInstance(end, datetime.datetime)

    def test_start_date_not_modified(self):
        start, _ = _parse_inclusive_date_range('2026-01-01', '2026-01-15')
        self.assertEqual(2026, start.year)
        self.assertEqual(1, start.month)
        self.assertEqual(1, start.day)

    def test_end_date_value_correct(self):
        _, end = _parse_inclusive_date_range('2026-01-01', '2026-03-15')
        self.assertEqual(2026, end.year)
        self.assertEqual(3, end.month)
        self.assertEqual(15, end.day)


class TestParseCaseTags(TestCase):

    def test_none_returns_empty_list(self):
        # The escalate/merge routes read `case_tags` straight off the request
        # body, so an omitted key arrives as None.
        self.assertEqual([], _parse_case_tags(None))

    def test_empty_string_returns_empty_list(self):
        self.assertEqual([], _parse_case_tags(''))

    def test_single_tag(self):
        self.assertEqual(['phishing'], _parse_case_tags('phishing'))

    def test_multiple_tags_split_on_comma(self):
        self.assertEqual(['phishing', 'malware'], _parse_case_tags('phishing,malware'))

    def test_surrounding_whitespace_stripped(self):
        self.assertEqual(['phishing', 'malware'], _parse_case_tags(' phishing , malware '))

    def test_empty_parts_dropped(self):
        self.assertEqual(['phishing', 'malware'], _parse_case_tags('phishing,,malware,'))

    def test_whitespace_only_parts_dropped(self):
        self.assertEqual(['phishing'], _parse_case_tags('phishing,   ,'))

    def test_only_separators_returns_empty_list(self):
        self.assertEqual([], _parse_case_tags(',,,'))

    def test_duplicates_removed(self):
        # `case_tags` is unique on (case_id, tag_id): appending the same
        # get-or-create row twice would fail the constraint.
        self.assertEqual(['phishing'], _parse_case_tags('phishing,phishing'))

    def test_duplicates_removed_after_stripping(self):
        self.assertEqual(['phishing'], _parse_case_tags('phishing, phishing '))

    def test_order_preserved(self):
        self.assertEqual(['c', 'a', 'b'], _parse_case_tags('c,a,b'))


class _StubTag:
    """Stands in for a `Tags` row: only the title is compared."""

    def __init__(self, tag_title):
        self.tag_title = tag_title


class _StubCase:
    """Stands in for a `Cases` row carrying an already-attached tag list."""

    def __init__(self, tag_titles):
        self.tags = [_StubTag(title) for title in tag_titles]


class TestNewCaseTagTitles(TestCase):

    def test_a_case_with_no_tags_takes_them_all(self):
        case = _StubCase([])
        self.assertEqual(['phishing', 'malware'], _new_case_tag_titles(case, 'phishing,malware'))

    def test_a_tag_the_case_already_has_is_skipped(self):
        # The regression. `Tags.save()` is get-or-create, so re-applying an
        # existing title hands back the row the case already holds, and
        # appending it again breaks the unique (case_id, tag_id).
        case = _StubCase(['phishing'])
        self.assertEqual(['malware'], _new_case_tag_titles(case, 'phishing,malware'))

    def test_a_case_that_has_every_tag_takes_none(self):
        case = _StubCase(['phishing', 'malware'])
        self.assertEqual([], _new_case_tag_titles(case, 'phishing,malware'))

    def test_existing_tags_are_matched_after_stripping(self):
        case = _StubCase(['phishing'])
        self.assertEqual([], _new_case_tag_titles(case, ' phishing '))

    def test_duplicates_in_the_string_are_still_removed(self):
        case = _StubCase([])
        self.assertEqual(['phishing'], _new_case_tag_titles(case, 'phishing,phishing'))

    def test_none_returns_empty_list(self):
        self.assertEqual([], _new_case_tag_titles(_StubCase(['phishing']), None))

    def test_empty_string_returns_empty_list(self):
        self.assertEqual([], _new_case_tag_titles(_StubCase([]), ''))

    def test_order_is_preserved(self):
        case = _StubCase(['b'])
        self.assertEqual(['c', 'a'], _new_case_tag_titles(case, 'c,b,a'))

    def test_matching_is_case_sensitive(self):
        # `tags.tag_title` is unique as stored, so 'Phishing' and 'phishing'
        # are different rows and both may legitimately attach.
        case = _StubCase(['phishing'])
        self.assertEqual(['Phishing'], _new_case_tag_titles(case, 'Phishing'))


class TestSelected(TestCase):

    def test_should_keep_the_objects_whose_uuid_is_selected_in_the_order_of_the_selection(self):
        first, second = SimpleNamespace(ioc_uuid=uuid.uuid4()), SimpleNamespace(ioc_uuid=uuid.uuid4())
        self.assertEqual([second, first], _selected([first, second], 'ioc_uuid', [str(second.ioc_uuid),
                                                                                   str(first.ioc_uuid)]))

    def test_should_keep_each_object_once(self):
        alert_ioc = SimpleNamespace(ioc_uuid=uuid.uuid4())
        self.assertEqual([alert_ioc], _selected([alert_ioc], 'ioc_uuid', [str(alert_ioc.ioc_uuid)] * 2))

    def test_should_skip_unknown_uuids_and_what_is_not_a_string(self):
        alert_ioc = SimpleNamespace(ioc_uuid=uuid.uuid4())
        self.assertEqual([], _selected([alert_ioc], 'ioc_uuid', [str(uuid.uuid4()), alert_ioc.ioc_uuid, None, 1]))

    def test_should_select_nothing_without_a_selection(self):
        self.assertEqual([], _selected([SimpleNamespace(ioc_uuid=uuid.uuid4())], 'ioc_uuid', None))


class TestCopyOf(TestCase):
    """An IOC or asset of a case is imported into another case as a copy."""

    def test_should_copy_the_columns_of_an_ioc_but_its_id_and_history(self):
        ioc_uuid = uuid.uuid4()
        ioc = Ioc(ioc_id=7, ioc_uuid=ioc_uuid, ioc_value='evil.example', ioc_type_id=2, case_id=1, user_id=3,
                  ioc_enrichment={'vt': [1]}, modification_history={'1': {'action': 'created'}})
        copy = _copy_of(ioc)
        self.assertIsNone(copy.ioc_id)
        self.assertIsNone(copy.modification_history)
        self.assertEqual((ioc_uuid, 'evil.example', 2, 1, 3),
                         (copy.ioc_uuid, copy.ioc_value, copy.ioc_type_id, copy.case_id, copy.user_id))
        self.assertEqual({'vt': [1]}, copy.ioc_enrichment)
        self.assertIsNot(ioc.ioc_enrichment, copy.ioc_enrichment)

    def test_should_not_carry_the_links_of_an_asset(self):
        asset = CaseAssets(asset_id=5, asset_name='host', asset_type_id=1, case_id=1, analysis_status_id=3)
        asset.iocs = [IocAssetLink(ioc_id=7)]
        copy = _copy_of(asset)
        self.assertIsNone(copy.asset_id)
        self.assertEqual(('host', 1, 1, 3),
                         (copy.asset_name, copy.asset_type_id, copy.case_id, copy.analysis_status_id))
        self.assertEqual([], copy.iocs)
        self.assertEqual([7], [link.ioc_id for link in asset.iocs])


class _ImportTestCase(TestCase):

    def setUp(self):
        self.added = []
        self.created = []
        for target, side_effect in (('add_ioc', self._add_ioc), ('create_asset', self._create_asset)):
            patcher = patch(f'app.datamgmt.alerts.alerts_db.{target}', side_effect=side_effect)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = patch('app.datamgmt.alerts.alerts_db.iris_current_user', SimpleNamespace(id=4))
        patcher.start()
        self.addCleanup(patcher.stop)

    def _add_ioc(self, ioc, user_id, case_id):
        ioc.ioc_id, ioc.case_id = 100 + len(self.added), case_id
        self.added.append(ioc)

    def _create_asset(self, asset, caseid, user_id):
        asset.asset_id, asset.case_id = 200 + len(self.created), caseid
        self.created.append(asset)
        return asset


class TestImportAlertIoc(_ImportTestCase):

    def test_should_use_the_ioc_the_case_has_without_adding_it_again(self):
        alert_ioc = Ioc(ioc_id=7, ioc_value='evil.example', ioc_type_id=2, case_id=1)
        self.assertEqual(9, _import_alert_ioc(alert_ioc, 2, {(2, 'evil.example'): 9}))
        self.assertEqual([], self.added)
        self.assertEqual(1, alert_ioc.case_id)

    def test_should_move_the_alert_ioc_without_a_case_into_the_case(self):
        alert_ioc = Ioc(ioc_id=7, ioc_value='evil.example', ioc_type_id=2)
        case_ioc_ids = {}
        self.assertEqual(100, _import_alert_ioc(alert_ioc, 2, case_ioc_ids))
        self.assertEqual([alert_ioc], self.added)
        self.assertEqual({(2, 'evil.example'): 100}, case_ioc_ids)

    def test_should_copy_the_ioc_of_another_case_and_leave_it_there(self):
        alert_ioc = Ioc(ioc_id=7, ioc_value='evil.example', ioc_type_id=2, case_id=1)
        self.assertEqual(100, _import_alert_ioc(alert_ioc, 2, {}))
        self.assertIsNot(alert_ioc, self.added[0])
        self.assertEqual((7, 1), (alert_ioc.ioc_id, alert_ioc.case_id))
        self.assertEqual(2, self.added[0].case_id)


class TestImportAlertAsset(_ImportTestCase):

    def test_should_use_the_asset_the_case_has_and_leave_its_status(self):
        alert_asset = CaseAssets(asset_id=5, asset_name='host', asset_type_id=1, case_id=1, analysis_status_id=3)
        self.assertEqual((8, False), _import_alert_asset(alert_asset, 2, {(1, 'host'): 8}, 1))
        self.assertEqual([], self.created)
        self.assertEqual(3, alert_asset.analysis_status_id)

    def test_should_move_the_alert_asset_without_a_case_into_the_case_with_the_status(self):
        alert_asset = CaseAssets(asset_id=5, asset_name='host', asset_type_id=1)
        self.assertEqual((200, True), _import_alert_asset(alert_asset, 2, {}, 1))
        self.assertEqual([alert_asset], self.created)
        self.assertEqual(1, alert_asset.analysis_status_id)

    def test_should_copy_the_asset_of_another_case_and_leave_its_status(self):
        alert_asset = CaseAssets(asset_id=5, asset_name='host', asset_type_id=1, case_id=1, analysis_status_id=3)
        self.assertEqual((200, True), _import_alert_asset(alert_asset, 2, {}, 1))
        self.assertIsNot(alert_asset, self.created[0])
        self.assertEqual((5, 1, 3), (alert_asset.asset_id, alert_asset.case_id, alert_asset.analysis_status_id))
        self.assertEqual((2, 1), (self.created[0].case_id, self.created[0].analysis_status_id))

    def test_should_create_an_asset_once_for_two_alert_assets_alike(self):
        case_asset_ids = {}
        _import_alert_asset(CaseAssets(asset_name='host', asset_type_id=1), 2, case_asset_ids, 1)
        self.assertEqual((200, False),
                         _import_alert_asset(CaseAssets(asset_name='host', asset_type_id=1), 2, case_asset_ids, 1))
        self.assertEqual(1, len(self.created))


class TestCaseIocsByKey(TestCase):

    def setUp(self):
        self.queries = []
        self.rows = []
        context = app.app_context()
        context.push()
        self.addCleanup(context.pop)
        patcher = patch.object(Query, 'all', autospec=True, side_effect=self._all)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _all(self, query):
        compiled = query.statement.compile(dialect=postgresql.dialect(), compile_kwargs={'literal_binds': True})
        self.queries.append(' '.join(str(compiled).split()))
        return self.rows

    def test_should_look_for_the_iocs_of_the_case_in_one_query(self):
        _case_iocs_by_key(2, [Ioc(ioc_value='a', ioc_type_id=1), Ioc(ioc_value='b', ioc_type_id=1)])
        self.assertEqual(1, len(self.queries))
        self.assertIn('ioc.case_id = 2', self.queries[0])
        self.assertIn('(ioc.ioc_type_id, ioc.ioc_value) IN (', self.queries[0])

    def test_should_keep_the_lowest_id_of_iocs_alike(self):
        self.rows = [SimpleNamespace(ioc_id=3, ioc_type_id=1, ioc_value='a'),
                     SimpleNamespace(ioc_id=4, ioc_type_id=1, ioc_value='a')]
        self.assertEqual({(1, 'a'): 3}, _case_iocs_by_key(2, [Ioc(ioc_value='a', ioc_type_id=1)]))
        self.assertIn('ORDER BY ioc.ioc_id', self.queries[0])

    def test_should_need_no_query_without_iocs(self):
        self.assertEqual({}, _case_iocs_by_key(2, []))
        self.assertEqual([], self.queries)
