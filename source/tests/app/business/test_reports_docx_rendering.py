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

"""DOCX reports must render case data as text, never as template source
(Jinja2 SSTI → RCE through the generator's re-render loop)."""

import os
import tempfile
from unittest import TestCase

from docx import Document
from docx_generator.exceptions.rendering_error import RenderingError

from app.business.reports.docx_rendering import IrisDocxGenerator


def _write_template(directory, *lines):
    path = os.path.join(directory, 'template.docx')
    document = Document()
    for line in lines:
        document.add_paragraph(line)
    document.save(path)
    return path


def _render(lines, data):
    with tempfile.TemporaryDirectory() as directory:
        template = _write_template(directory, *lines)
        output = os.path.join(directory, 'output.docx')
        IrisDocxGenerator().generate_docx('/', template, data, output)
        return '\n'.join(paragraph.text for paragraph in Document(output).paragraphs)


class TestIrisDocxGenerator(TestCase):

    def test_template_placeholders_are_rendered(self):
        text = _render(['Case: {{ case.name }}'], {'case': {'name': 'Ransomware'}})
        self.assertIn('Case: Ransomware', text)

    def test_expression_in_case_data_is_not_evaluated(self):
        text = _render(['{{ description }}'], {'description': '{{ 7*7 }}'})
        self.assertIn('{{ 7*7 }}', text)
        self.assertNotIn('49', text)

    def test_statement_in_case_data_is_not_evaluated(self):
        payload = "{% for x in range(3) %}LOOP{% endfor %}"
        text = _render(['{{ description }}'], {'description': payload})
        self.assertNotIn('LOOPLOOP', text)

    def test_template_cannot_reach_python_internals(self):
        with self.assertRaises(RenderingError):
            _render(["{{ ''.__class__.__mro__ }}"], {})
