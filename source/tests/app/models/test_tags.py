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

"""`Tags.save()` registers a tag that requests bring in concurrently.

Two requests carrying the same new tag both miss the lookup; the loser of
the race used to fail on the unique constraint on the title, and its whole
request with it (#1173). The session is patched out; what is tested is the
SQL the insert compiles to and the tag handed back.
"""

from unittest import TestCase
from unittest.mock import patch

from sqlalchemy.dialects import postgresql

from app import app
from app.db import db
from app.models.models import Tags


class TestTagsSave(TestCase):

    def setUp(self):
        context = app.app_context()
        context.push()
        self.addCleanup(context.pop)

    def _save(self, tag, lookups):
        with patch.object(Tags, 'query') as query, patch.object(db, 'session') as session:
            query.filter_by.return_value.first.side_effect = lookups
            saved = tag.save()
        return saved, session

    def test_an_existing_tag_is_returned_without_an_insert(self):
        existing = Tags('known')

        saved, session = self._save(Tags('known'), [existing])

        self.assertIs(existing, saved)
        session.execute.assert_not_called()
        session.commit.assert_not_called()

    def test_a_new_tag_skips_the_title_if_another_request_inserted_it(self):
        _saved, session = self._save(Tags('new', namespace='space'), [None, Tags('new')])

        statement = session.execute.call_args.args[0]
        compiled = statement.compile(dialect=postgresql.dialect())
        sql = str(compiled).lower()
        self.assertIn('insert into tags', sql)
        self.assertIn('on conflict (tag_title) do nothing', sql)
        self.assertEqual('new', compiled.params['tag_title'])
        self.assertEqual('space', compiled.params['tag_namespace'])
        session.add.assert_not_called()
        session.commit.assert_called_once()

    def test_a_new_tag_returns_the_row_whichever_request_inserted_it(self):
        registered = Tags('new')

        saved, _session = self._save(Tags('new'), [None, registered])

        self.assertIs(registered, saved)
