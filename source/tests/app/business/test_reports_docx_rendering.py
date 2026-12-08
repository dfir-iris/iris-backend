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
(Jinja2 SSTI → RCE through the generator's re-render loop), and the
`markdown` filter must produce a document Word can open (#1158)."""

import os
import tempfile
import zipfile
from unittest import TestCase
from unittest.mock import patch

from docx import Document
from docx_generator.adapters.docx.style_adapter import DocxStyleAdapter
from docx_generator.exceptions.rendering_error import RenderingError
from lxml import etree

import app
from app.business.reports.docx_rendering import IrisDocxGenerator

_W = '{http://schemas.openxmlformats.org/wordprocessingml/2006/main}'

# The smallest `##BEGIN STYLE##` block the markdown filter accepts: it
# styles plain paragraphs and nothing else.
_PARAGRAPH_ONLY_STYLE = ['##BEGIN STYLE default##', '##paragraph##', '##END STYLE##']

_RICH_MARKDOWN = (
    '# Title\n\n'
    'Some **bold**, *italic*, ~~old~~ and `code` with a [link](https://example.org)\n\n'
    '- first\n- second\n\n'
    '> quoted\n\n'
    '| host | verdict |\n|---|---|\n| ws-01 | compromised |\n'
)

_SHIPPED_TEMPLATE = os.path.join(os.path.dirname(app.__file__), 'templates', 'docx_reports', 'iris_report_template.docx')


def _write_template(directory, *lines):
    path = os.path.join(directory, 'template.docx')
    document = Document()
    for line in lines:
        document.add_paragraph(line)
    document.save(path)
    return path


def _generate(template, data, output):
    # The vendored style adapter keeps every template's styles in one
    # class-level dict, so start each render from an empty one.
    with patch.dict(DocxStyleAdapter._data, dict.fromkeys(DocxStyleAdapter._data)):
        IrisDocxGenerator().generate_docx('/', template, data, output)


def _render(lines, data):
    with tempfile.TemporaryDirectory() as directory:
        template = _write_template(directory, *lines)
        output = os.path.join(directory, 'output.docx')
        _generate(template, data, output)
        return '\n'.join(paragraph.text for paragraph in Document(output).paragraphs)


def _render_document(template, data):
    with tempfile.TemporaryDirectory() as directory:
        output = os.path.join(directory, 'output.docx')
        _generate(template, data, output)
        with zipfile.ZipFile(output) as package:
            document_xml = package.read('word/document.xml')
        return document_xml, Document(output)


def _render_lines(lines, data):
    with tempfile.TemporaryDirectory() as directory:
        return _render_document(_write_template(directory, *lines), data)


def _word_refusals(document_xml):
    """Markup the WordprocessingML schema forbids and Word refuses to open:
    elements inside a text node, text directly in a paragraph, run or
    table, table properties after the table grid."""
    refusals = []
    root = etree.fromstring(document_xml)
    for text in root.iter(f'{_W}t'):
        if len(text):
            refusals.append(f'element inside w:t: {etree.tostring(text)[:80]}')
    for tag in ('p', 'r', 'hyperlink', 'tbl', 'tr', 'tc'):
        for element in root.iter(f'{_W}{tag}'):
            stray = [element.text] + [child.tail for child in element]
            if any(part and part.strip() for part in stray):
                refusals.append(f'text directly in w:{tag}: {etree.tostring(element)[:80]}')
    for table in root.iter(f'{_W}tbl'):
        layout = [child.tag for child in table if child.tag in (f'{_W}tblPr', f'{_W}tblGrid')]
        if layout != [f'{_W}tblPr', f'{_W}tblGrid']:
            refusals.append('w:tblPr must come before w:tblGrid')
    return refusals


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


class TestIrisDocxGeneratorMarkdown(TestCase):

    def test_inline_markdown_field_should_replace_its_paragraph(self):
        document_xml, document = _render_lines(['{{ description|markdown }}', *_PARAGRAPH_ONLY_STYLE],
                                               {'description': 'First paragraph\n\nSecond **bold** paragraph'})
        self.assertEqual([], _word_refusals(document_xml))
        texts = [paragraph.text for paragraph in document.paragraphs]
        self.assertIn('First paragraph', texts)
        self.assertIn('Second bold paragraph', texts)

    def test_paragraph_markdown_field_should_still_render(self):
        document_xml, document = _render_lines(['{{p description|markdown }}', *_PARAGRAPH_ONLY_STYLE],
                                               {'description': 'One line'})
        self.assertEqual([], _word_refusals(document_xml))
        self.assertIn('One line', [paragraph.text for paragraph in document.paragraphs])

    def test_markdown_field_sharing_its_paragraph_should_stay_in_place(self):
        _, document = _render_lines(['Summary: {{ description|markdown }}', *_PARAGRAPH_ONLY_STYLE],
                                    {'description': 'text'})
        self.assertTrue(any(paragraph.text.startswith('Summary: ') for paragraph in document.paragraphs))

    def test_markdown_styles_missing_from_the_template_should_not_write_none(self):
        document_xml, document = _render_lines(['{{ description|markdown }}', *_PARAGRAPH_ONLY_STYLE],
                                               {'description': _RICH_MARKDOWN})
        self.assertEqual([], _word_refusals(document_xml))
        self.assertNotIn(b'None', document_xml)
        title = next(paragraph for paragraph in document.paragraphs if paragraph.text == 'Title')
        self.assertEqual('Heading 1', title.style.name)

    def test_markdown_table_should_have_one_grid_column_per_column(self):
        document_xml, document = _render_lines(['{{ description|markdown }}', *_PARAGRAPH_ONLY_STYLE],
                                               {'description': '| a | b | c |\n|---|---|---|\n| 1 | 2 | 3 |\n'})
        self.assertEqual([], _word_refusals(document_xml))
        table = document.tables[0]
        self.assertEqual(3, len(table.columns))
        self.assertEqual(['1', '2', '3'], [cell.text for cell in table.rows[1].cells])

    def test_shipped_investigation_template_should_render_a_document_word_can_open(self):
        document_xml, document = _render_document(_SHIPPED_TEMPLATE,
                                                  {'case': {'name': 'Phishing', 'description': _RICH_MARKDOWN}})
        self.assertEqual([], _word_refusals(document_xml))
        self.assertIn('ws-01', [cell.text for table in document.tables for row in table.rows for cell in row.cells])
