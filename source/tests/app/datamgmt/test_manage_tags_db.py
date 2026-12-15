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

"""`add_db_tag` registers a tag that requests bring in concurrently.

Two requests carrying the same new tag both miss the lookup; the loser of
the race used to fail on the unique constraint on the title, and its whole
request with it (#1173). The session is patched out; what is tested is the
SQL the insert compiles to and the tag handed back.
"""

from unittest import TestCase
from unittest.mock import patch

from sqlalchemy.dialects import postgresql

from app import app
from app.datamgmt.manage import manage_tags_db as module
from app.models.models import Tags


class TestAddDbTag(TestCase):

    def setUp(self):
        context = app.app_context()
        context.push()
        self.addCleanup(context.pop)

    def _add_db_tag(self, title, lookups):
        with patch.object(Tags, 'query') as query, patch.object(module.db, 'session') as session:
            query.filter_by.return_value.first.side_effect = lookups
            tag = module.add_db_tag(title)
        return tag, session

    def test_an_existing_tag_is_returned_without_an_insert(self):
        existing = Tags('known')

        tag, session = self._add_db_tag('known', [existing])

        self.assertIs(existing, tag)
        session.execute.assert_not_called()
        session.commit.assert_not_called()

    def test_a_new_tag_skips_the_title_if_another_request_inserted_it(self):
        _tag, session = self._add_db_tag('new', [None, Tags('new')])

        statement = session.execute.call_args.args[0]
        sql = str(statement.compile(dialect=postgresql.dialect())).lower()
        self.assertIn('insert into tags', sql)
        self.assertIn('on conflict (tag_title) do nothing', sql)
        session.commit.assert_called_once()

    def test_a_new_tag_returns_the_row_whichever_request_inserted_it(self):
        registered = Tags('new')

        tag, _session = self._add_db_tag('new', [None, registered])

        self.assertIs(registered, tag)
