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

"""`modification_history` is the server-maintained audit trail: every
schema exposes it on dump, none lets a request body rewrite it."""

from unittest import TestCase

from app import app
from app.schema.marshables import AlertClusterSchema
from app.schema.marshables import AlertSchema
from app.schema.marshables import CaseAssetsSchema
from app.schema.marshables import CaseDetailsSchema
from app.schema.marshables import CaseEvidenceSchema
from app.schema.marshables import CaseNoteSchema
from app.schema.marshables import CaseSchema
from app.schema.marshables import CaseSchemaForAPIV2
from app.schema.marshables import CaseTaskSchema
from app.schema.marshables import DSFileSchema
from app.schema.marshables import EventSchema
from app.schema.marshables import IocSchema
from app.schema.marshables import IocSchemaForAPIV2

_SCHEMAS = (
    AlertClusterSchema,
    AlertSchema,
    CaseAssetsSchema,
    CaseDetailsSchema,
    CaseEvidenceSchema,
    CaseNoteSchema,
    CaseSchema,
    CaseSchemaForAPIV2,
    CaseTaskSchema,
    DSFileSchema,
    EventSchema,
    IocSchema,
    IocSchemaForAPIV2,
)


class TestModificationHistoryReadOnly(TestCase):

    def test_never_loaded(self):
        with app.app_context():
            for schema_class in _SCHEMAS:
                with self.subTest(schema=schema_class.__name__):
                    schema = schema_class()
                    self.assertNotIn('modification_history', schema.load_fields)

    def test_still_dumped(self):
        with app.app_context():
            for schema_class in _SCHEMAS:
                with self.subTest(schema=schema_class.__name__):
                    self.assertIn('modification_history', schema_class().dump_fields)
