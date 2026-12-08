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

"""DOCX report rendering that never treats case data as template source.

The vendored `docx_generator` renders with a plain, unsandboxed
`jinja2.Environment`, then rescans the generated document and, whenever
it still contains `{{ ... }}` or `{% ... %}`, renders the *output* again
(up to five times). Case data rendered in the first pass therefore
became template source in the second, so any analyst able to write a
case description, note, IOC, ... could run arbitrary Python on the
backend by generating a DOCX report (Jinja2 SSTI → RCE, NVISO report on
v3.0.0-beta.22).

`IrisDocxGenerator` keeps the generator's filters, globals and error
handling but renders exactly once, in IRIS' sandboxed Jinja environment.
Data substituted into the template is output, never re-parsed. The one
feature lost is the expansion of placeholders inside sub-documents
inserted with `addSubDocument`, which the shipped templates do not use.

It also keeps the `markdown` filter's output valid WordprocessingML, which
Word refuses to open otherwise (#1158): the paragraphs it produces replace
the field's paragraph instead of landing inside a text run, styles the
template does not define no longer come out as the text `None`, and
tables get their properties ahead of their grid.
"""

import os
import re
from typing import Dict

from docxtpl import DocxTemplate
from docx_generator.adapters.docx.style_adapter import get_document_render_styles
from docx_generator.adapters.mistletoe.DocxRenderer import DocxRenderer
from docx_generator.docx_generator import DocxGenerator
from docx_generator.exceptions.rendering_error import RenderingError

from app.iris_engine.utils.common import IrisJinjaEnv

# A `{{ x|markdown }}` field alone in its paragraph. The filter renders
# whole paragraphs and tables, so the field has to replace its paragraph
# (docxtpl's `{{p ... }}`); left inline they end up inside a `<w:t>`.
# Templates uploaded from the shipped sample before it was fixed still
# use the inline form.
_INLINE_MARKDOWN_FIELD = re.compile(r'\{\{\s*(?!(?:p|r|tr|tc)\s)[^{}]*\|\s*markdown\b[^{}]*\}\}')
_PARAGRAPH = re.compile(r'<w:p[ >](?:(?!<w:p[ >]).)*?</w:p>', re.DOTALL)
_TEXT = re.compile(r'<w:t(?: [^>]*)?>([^<]*)</w:t>')

# What the markdown renderer uses for a style the template's
# `##BEGIN STYLE##` block leaves out, instead of writing `None` into the
# document. The shipped sample defines no headings, links or quotes.
_STYLE_FALLBACKS = {
    'header1': '<w:pPr><w:pStyle w:val="Heading1"/></w:pPr>',
    'header2': '<w:pPr><w:pStyle w:val="Heading2"/></w:pPr>',
    'header3': '<w:pPr><w:pStyle w:val="Heading3"/></w:pPr>',
    'header4': '<w:pPr><w:pStyle w:val="Heading4"/></w:pPr>',
    'header5': '<w:pPr><w:pStyle w:val="Heading5"/></w:pPr>',
    'quote': '<w:pPr><w:pStyle w:val="Quote"/></w:pPr>',
    'strong': '<w:rPr><w:b/></w:rPr>',
    'italic': '<w:rPr><w:i/></w:rPr>',
    'strike': '<w:rPr><w:strike/></w:rPr>',
    'hyperlink': '<w:rPr><w:rStyle w:val="Hyperlink"/></w:rPr>',
    'table': '<w:tblPr><w:tblW w:w="0" w:type="auto"/></w:tblPr>',
}

# Text width of an A4 page with Word's default margins, in twips.
_TABLE_WIDTH = 9016


def _promote_inline_markdown_field(paragraph_match) -> str:
    paragraph = paragraph_match.group(0)
    text = ''.join(_TEXT.findall(paragraph)).strip()
    if not _INLINE_MARKDOWN_FIELD.fullmatch(text):
        return paragraph
    return paragraph.replace('{{', '{{p ', 1)


class _IrisDocxTemplate(DocxTemplate):

    def patch_xml(self, src_xml):
        return super().patch_xml(_PARAGRAPH.sub(_promote_inline_markdown_field, src_xml))


class _StyleWithFallbacks:

    def __init__(self, style):
        self._style = style

    def __getattr__(self, name):
        value = getattr(self._style, name)
        if value is None:
            return _STYLE_FALLBACKS.get(name, '')
        return value


class _IrisDocxRenderer(DocxRenderer):

    def set_style(self, style):
        super().set_style(_StyleWithFallbacks(style))

    def render_table(self, token):
        # The vendored renderer writes a one-column grid ahead of the table
        # properties, crashes on tables without a header row, and Word
        # wants `tblPr` first and one `gridCol` per column.
        header = getattr(token, 'header', None)
        rows = ([header] if header else []) + list(token.children)
        columns = max([len(row.children) for row in rows] or [1])
        grid = f'<w:gridCol w:w="{_TABLE_WIDTH // columns}"/>' * columns
        header_xml = self.render(header) if header else ''
        return f'<w:tbl>{self.style.table}<w:tblGrid>{grid}</w:tblGrid>{header_xml}{self.render_inner(token)}</w:tbl>'


class IrisDocxGenerator(DocxGenerator):

    def _recursive_rendering(self, base_path: str, template_path: str, data: Dict, output_path: str, render_level: int):
        loaded_template = _IrisDocxTemplate(template_path)
        template_styles = get_document_render_styles(template_path)

        docx_renderer = _IrisDocxRenderer(loaded_template, self._image_handler)

        jinja_environment = IrisJinjaEnv()

        self._set_jinja2_custom_environment(base_path, loaded_template, jinja_environment, docx_renderer, template_styles)

        try:
            loaded_template.render(data, jinja_env=jinja_environment, autoescape=True)
        except RenderingError as e:
            raise e
        except Exception as e:
            raise RenderingError(self._logger, f'{e} ({os.path.basename(template_path)})')

        loaded_template.save(output_path)
        self._logger.info('Rendering process completed !')
