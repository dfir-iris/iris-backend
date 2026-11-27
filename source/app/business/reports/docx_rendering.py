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
"""

import os
from typing import Dict

from docxtpl import DocxTemplate
from docx_generator.adapters.docx.style_adapter import get_document_render_styles
from docx_generator.adapters.mistletoe.DocxRenderer import DocxRenderer
from docx_generator.docx_generator import DocxGenerator
from docx_generator.exceptions.rendering_error import RenderingError

from app.iris_engine.utils.common import IrisJinjaEnv


class IrisDocxGenerator(DocxGenerator):

    def _recursive_rendering(self, base_path: str, template_path: str, data: Dict, output_path: str, render_level: int):
        loaded_template = DocxTemplate(template_path)
        template_styles = get_document_render_styles(template_path)

        docx_renderer = DocxRenderer(loaded_template, self._image_handler)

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
