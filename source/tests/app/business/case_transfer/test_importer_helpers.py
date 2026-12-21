#  IRIS Source Code
#  Copyright (C) 2026 - DFIR-IRIS
#  contact@dfir-iris.org

"""Unit tests for pure helpers in business/case_transfer/importer.py."""

from unittest import TestCase
from unittest.mock import patch

from app.business.case_transfer.importer import _assert_customer_usable
from app.business.case_transfer.importer import _case_name
from app.models.errors import BusinessProcessingError


class TestCaseName(TestCase):

    def test_basic_name_gets_prefixed(self):
        result = _case_name('Ransomware Attack', 42)
        self.assertEqual('#42 - Ransomware Attack', result)

    def test_existing_prefix_stripped_and_new_applied(self):
        result = _case_name('#7 - Old Case Name', 99)
        self.assertEqual('#99 - Old Case Name', result)

    def test_none_raw_name_uses_default(self):
        result = _case_name(None, 10)
        self.assertEqual('#10 - Imported case', result)

    def test_empty_raw_name_uses_default(self):
        result = _case_name('', 5)
        self.assertEqual('#5 - Imported case', result)

    def test_whitespace_only_name_uses_default(self):
        result = _case_name('   ', 3)
        self.assertEqual('#3 - Imported case', result)

    def test_long_name_truncated_to_256(self):
        long_name = 'x' * 300
        result = _case_name(long_name, 1)
        self.assertLessEqual(len(result), 256)

    def test_prefix_stripped_even_with_multi_digit_id(self):
        result = _case_name('#12345 - Some incident', 1)
        self.assertEqual('#1 - Some incident', result)

    def test_name_without_prefix_kept_intact(self):
        result = _case_name('Fresh Case', 7)
        self.assertEqual('#7 - Fresh Case', result)

    def test_result_starts_with_hash_and_id(self):
        result = _case_name('Phishing', 8)
        self.assertTrue(result.startswith('#8 - '))


class TestAssertCustomerUsable(TestCase):

    _CASE_ROW = {'client_id': 'customer:1'}

    @staticmethod
    def _usable(*customer_ids):
        return lambda customer_id: customer_id in customer_ids

    def _assert(self, ref_map, created=(), may_use_customer=None, case_row=None):
        _assert_customer_usable(self._CASE_ROW if case_row is None else case_row, ref_map, list(created),
                                may_use_customer)

    @patch('app.business.case_transfer.importer.lookup_row_exists', return_value=True)
    def test_a_customer_the_caller_can_use_passes(self, _exists):
        self._assert({'customer:1': 4}, may_use_customer=self._usable(4))

    @patch('app.business.case_transfer.importer.lookup_row_exists', return_value=True)
    def test_a_customer_the_caller_cannot_use_is_refused(self, _exists):
        with self.assertRaises(BusinessProcessingError):
            self._assert({'customer:1': 4}, may_use_customer=self._usable(9))

    @patch('app.business.case_transfer.importer.lookup_row_exists', return_value=False)
    def test_an_unknown_customer_gets_the_same_answer(self, _exists):
        messages = []
        for ref_map in ({'customer:1': 4}, {'customer:1': 123456}):
            with self.assertRaises(BusinessProcessingError) as raised:
                self._assert(ref_map, may_use_customer=self._usable(123456))
            messages.append(raised.exception.get_message())
        self.assertEqual(messages[1], messages[0])

    @patch('app.business.case_transfer.importer.lookup_row_exists', return_value=True)
    def test_no_predicate_refuses(self, _exists):
        with self.assertRaises(BusinessProcessingError):
            self._assert({'customer:1': 4})

    @patch('app.business.case_transfer.importer.lookup_row_exists')
    def test_a_customer_created_by_this_import_passes(self, exists):
        self._assert({'customer:1': 12}, created=[{'lookup': 'customer', 'name': 'Acme', 'id': 12}])
        exists.assert_not_called()

    @patch('app.business.case_transfer.importer.lookup_row_exists', return_value=True)
    def test_a_created_row_of_another_kind_does_not_count(self, _exists):
        with self.assertRaises(BusinessProcessingError):
            self._assert({'customer:1': 12}, created=[{'lookup': 'tag', 'name': 'Acme', 'id': 12}],
                         may_use_customer=self._usable(4))

    @patch('app.business.case_transfer.importer.lookup_row_exists', return_value=True)
    def test_the_case_row_cannot_point_its_customer_at_another_ref(self, _exists):
        ref_map = {'customer:1': 4, 'user:1': 1}
        with self.assertRaises(BusinessProcessingError):
            self._assert(ref_map, may_use_customer=self._usable(4), case_row={'client_id': 'user:1'})

    @patch('app.business.case_transfer.importer.lookup_row_exists', return_value=True)
    def test_an_id_that_is_not_an_integer_is_refused(self, exists):
        for customer_id in ('4', True, 4.0):
            with self.subTest(customer_id=customer_id), self.assertRaises(BusinessProcessingError):
                self._assert({'customer:1': customer_id}, may_use_customer=lambda _: True)
        exists.assert_not_called()

    def test_an_unresolved_or_missing_customer_is_refused(self):
        for case_row in ({'client_id': 'customer:2'}, {}, {'client_id': ['customer:1']}):
            with self.subTest(case_row=case_row), self.assertRaises(BusinessProcessingError):
                self._assert({'customer:1': 4}, may_use_customer=lambda _: True, case_row=case_row)
