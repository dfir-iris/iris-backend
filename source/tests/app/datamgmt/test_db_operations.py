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

"""`create_safe` looks the row up by its keyword arguments only: the
`defaults` are set on creation, never matched (#11). No DB."""

from unittest import TestCase
from unittest.mock import Mock

from app.datamgmt.db_operations import create_safe


class TestCreateSafe(TestCase):

    def setUp(self):
        self._session = Mock()
        self._model = Mock()
        self._lookup = self._session.query.return_value.filter_by

    def test_creates_the_row_with_its_defaults_when_missing(self):
        self._lookup.return_value.first.return_value = None

        created = create_safe(self._session, self._model, name='domain', defaults={'description': 'A domain name'})

        self.assertTrue(created)
        self._lookup.assert_called_once_with(name='domain')
        self._model.assert_called_once_with(name='domain', description='A domain name')
        self._session.add.assert_called_once_with(self._model.return_value)
        self._session.commit.assert_called_once_with()

    def test_leaves_an_existing_row_as_it_is(self):
        self._lookup.return_value.first.return_value = Mock()

        created = create_safe(self._session, self._model, name='domain', defaults={'description': 'A domain name'})

        self.assertFalse(created)
        self._lookup.assert_called_once_with(name='domain')
        self._model.assert_not_called()
        self._session.add.assert_not_called()

    def test_without_defaults_creates_the_row_from_the_lookup(self):
        self._lookup.return_value.first.return_value = None

        create_safe(self._session, self._model, name='Investigation')

        self._model.assert_called_once_with(name='Investigation')
