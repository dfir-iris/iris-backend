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

"""The IOCs and assets an asset or event links to are those of its case.

An id of another case and an id that does not exist get the same answer,
so the refusal does not tell whether an object of another case exists.
The lookups are patched out: they are checked in
`tests/app/datamgmt/test_ioc_asset_link_case_scoping.py`."""

from unittest import TestCase
from unittest.mock import patch

from app.business.case_links import case_links_check_assets
from app.business.case_links import case_links_check_iocs
from app.models.errors import BusinessProcessingError


class TestCaseLinksCheckIocs(TestCase):

    def setUp(self):
        patcher = patch('app.business.case_links.get_case_ioc_ids', return_value={1, 2})
        self.lookup = patcher.start()
        self.addCleanup(patcher.stop)

    def _refusal(self, ioc_ids):
        with self.assertRaises(BusinessProcessingError) as context:
            case_links_check_iocs(3, ioc_ids, 'ioc_links')
        return context.exception

    def test_should_return_the_ids_of_iocs_of_the_case(self):
        self.assertEqual([1, 2], case_links_check_iocs(3, [1, 2], 'ioc_links'))

    def test_should_look_for_the_ids_in_the_case_in_one_lookup(self):
        case_links_check_iocs(3, [2, 1], 'ioc_links')
        self.lookup.assert_called_once_with(3, [2, 1])

    def test_should_read_strings_of_digits_as_the_web_app_sends_them(self):
        self.assertEqual([1, 2], case_links_check_iocs(3, ['1', '2'], 'ioc_links'))

    def test_should_read_integral_floats(self):
        self.assertEqual([1], case_links_check_iocs(3, [1.0], 'ioc_links'))

    def test_should_keep_each_id_once_in_its_order(self):
        self.assertEqual([2, 1], case_links_check_iocs(3, [2, '1', 2, 1], 'ioc_links'))

    def test_should_accept_an_empty_list_without_a_lookup(self):
        self.lookup.return_value = set()
        self.assertEqual([], case_links_check_iocs(3, [], 'ioc_links'))

    def test_should_refuse_an_id_outside_the_case(self):
        refusal = self._refusal([1, 12])
        message = 'ioc_links must reference IOCs of this case (not found in it: 12)'
        self.assertEqual(message, refusal.get_message())
        self.assertEqual({'ioc_links': [message]}, refusal.get_data())

    def test_should_answer_the_same_for_an_ioc_of_another_case_and_a_missing_one(self):
        # The lookup only knows the case's IOCs: 12 may be another case's
        # and 99 may not exist, the refusal names both alike
        self.assertEqual('ioc_links must reference IOCs of this case (not found in it: 12, 99)',
                         self._refusal([12, 1, 99]).get_message())

    def test_should_name_every_id_outside_the_case(self):
        ids = list(range(100, 150))
        self.assertIn(', '.join(str(ioc_id) for ioc_id in ids), self._refusal(ids).get_message())

    def test_should_refuse_what_is_not_a_list(self):
        for value in ('1', 1, {'1': 1}, None):
            with self.subTest(value=value):
                self.assertEqual('ioc_links must be a list of integers', self._refusal(value).get_message())

    def test_should_refuse_what_is_not_an_integer(self):
        for value in ('a', '-1', '1.5', 1.5, True, None, [1], '١', '1' * 5000):
            with self.subTest(value=value):
                self.assertEqual('ioc_links must be a list of integers', self._refusal([value]).get_message())
        self.lookup.assert_not_called()


class TestCaseLinksCheckAssets(TestCase):

    def setUp(self):
        patcher = patch('app.business.case_links.get_case_asset_ids', return_value={5})
        self.lookup = patcher.start()
        self.addCleanup(patcher.stop)

    def test_should_return_the_ids_of_assets_of_the_case(self):
        self.assertEqual([5], case_links_check_assets(3, ['5'], 'event_assets'))
        self.lookup.assert_called_once_with(3, [5])

    def test_should_refuse_an_asset_outside_the_case_under_its_field(self):
        with self.assertRaises(BusinessProcessingError) as context:
            case_links_check_assets(3, [5, 6], 'event_assets')
        message = 'event_assets must reference assets of this case (not found in it: 6)'
        self.assertEqual(message, context.exception.get_message())
        self.assertEqual({'event_assets': [message]}, context.exception.get_data())
