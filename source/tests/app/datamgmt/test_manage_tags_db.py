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

"""`add_db_tag` registers the tags of the payloads the schemas load.

It is how the alert schema registers tags, where concurrent requests
bringing the same new tag failed on the unique constraint on the title
(#1173). The race itself is handled by `Tags.save()`, see
tests/app/models/test_tags.py; the session is patched out here as well.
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

    def _add_db_tag(self, lookups, *args):
        with patch.object(Tags, 'query') as query, patch.object(module.db, 'session') as session:
            query.filter_by.return_value.first.side_effect = lookups
            tag = module.add_db_tag(*args)
        return tag, session

    def _inserted(self, session):
        statement = session.execute.call_args.args[0]
        return statement.compile(dialect=postgresql.dialect())

    def test_a_new_tag_skips_the_title_if_another_request_inserted_it(self):
        registered = Tags('new')

        tag, session = self._add_db_tag([None, registered], 'new')

        self.assertIn('on conflict (tag_title) do nothing', str(self._inserted(session)).lower())
        self.assertIs(registered, tag)

    def test_a_new_tag_is_registered_in_its_namespace(self):
        _tag, session = self._add_db_tag([None, Tags('new')], 'new', 'space')

        self.assertEqual('space', self._inserted(session).params['tag_namespace'])
