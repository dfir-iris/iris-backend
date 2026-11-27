#  IRIS Source Code
#  Copyright (C) 2022 - DFIR IRIS Team
#  contact@dfir-iris.org
#  Copyright (C) 2021 - Airbus CyberSecurity (SAS)
#  ir@cyberactionlab.net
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

import logging as log
import os
from datetime import datetime

from app.models.errors import BusinessProcessingError
from app.blueprints.iris_user import iris_current_user
from docx_generator.exceptions import rendering_error

from app import app
from app.business.case_graph import case_graph_report_context
from app.business.cases import cases_export_to_json

from app.datamgmt.activities.activities_db import get_auto_activities
from app.datamgmt.activities.activities_db import get_manual_activities
from app.iris_engine.utils.tracker import track_activity

from app.models.models import CaseTemplateReport

from app.business.reports.ImageHandler import ImageHandler
from app.business.reports.docx_rendering import IrisDocxGenerator
from app.business.reports.naming import build_report_filename
from app.business.reports.naming import resolve_output_path
from app.iris_engine.utils.common import IrisJinjaEnv

LOG_FORMAT = '%(asctime)s :: %(levelname)s :: %(module)s :: %(funcName)s :: %(message)s'
log.basicConfig(level=log.INFO, format=LOG_FORMAT)


def _get_docid():
    return '{}'.format(datetime.utcnow().strftime('%y%m%d_%H%M'))


def _get_case_info(case_identifier):
    case_info = cases_export_to_json(case_identifier)

    # Get customer, user and case title
    case_info['doc_id'] = _get_docid()
    case_info['user'] = iris_current_user.name

    # Set date
    case_info['date'] = datetime.utcnow().strftime("%Y-%m-%d")
    customer_name = case_info['case'].get('client').get('customer_name')
    case_info['case']['for_customer'] = f'{customer_name} (legacy::use client.customer_name)'

    # Investigation graph: `graph` ({nodes, edges}) and `graph_snapshot`
    # (base64 PNG of the report-default view, or None)
    case_info.update(case_graph_report_context(case_identifier))

    return case_info


def _get_activity_info(case_identifier):
    auto_activities = get_auto_activities(case_identifier)
    manual_activities = get_manual_activities(case_identifier)
    case_info_in = _get_case_info(case_identifier)

    doc_id = _get_docid()

    case_info = {
        'auto_activities': auto_activities,
        'manual_activities': manual_activities,
        'date': datetime.utcnow(),
        'gen_user': iris_current_user.name,
        'case': {'name': case_info_in['case'].get('name'),
                 'open_date': case_info_in['case'].get('open_date'),
                 'for_customer': case_info_in['case'].get('for_customer'),
                 'client': case_info_in['case'].get('client')
                 },
        'doc_id': doc_id
    }

    return case_info


def _get_case_info_according_to_type(case_identifier, doc_type):
    """Returns case information

    Args:
        doc_type (_type_): Investigation or Activities report

    Returns:
        _type_: case info
    """
    if doc_type == 'Investigation':
        return _get_case_info(case_identifier)
    if doc_type == 'Activities':
        return _get_activity_info(case_identifier)

    return None


def _naming_substitutions(case_info):
    """The `%tag%` table the naming format is expanded against.

    `%customer%` and `%case_name%` come from case data any analyst with
    write access can set, so they are scrubbed by `build_report_filename`
    along with the admin-supplied format itself.
    """
    return {
        '%code_name%': case_info['doc_id'],
        '%customer%': case_info['case'].get('client', {}).get('customer_name'),
        '%case_name%': case_info['case'].get('name'),
        '%date%': datetime.utcnow().strftime('%Y-%m-%d'),
    }


class IrisMakeDocReport:
    """
    Generates a DOCX report for the case
    """

    def __init__(self, tmp_dir, report_id, caseid, safe_mode=False):
        self._tmp = tmp_dir
        self._report_id = report_id
        self._caseid = caseid
        self._safe_mode = safe_mode

    def generate_doc_report(self, doc_type):
        case_info = _get_case_info_according_to_type(self._caseid, doc_type)
        if case_info is None:
            log.error('Unknown report type')
            track_activity('failed to generate report')
            raise BusinessProcessingError('Unknown report type')

        report = CaseTemplateReport.query.filter(CaseTemplateReport.id == self._report_id).first()

        name = build_report_filename(report.naming_format, '.docx',
                                     _naming_substitutions(case_info))
        output_file_path = resolve_output_path(self._tmp, name)

        try:

            if not self._safe_mode:
                image_handler = ImageHandler(template=None, base_path='/', case_identifier=self._caseid)
            else:
                image_handler = None

            generator = IrisDocxGenerator(image_handler=image_handler)
            generator.generate_docx("/",
                                    os.path.join(app.config['TEMPLATES_PATH'], report.internal_reference),
                                    case_info,
                                    output_file_path
                                    )

            return output_file_path

        except rendering_error.RenderingError as e:
            track_activity('failed to generate report')
            raise BusinessProcessingError('Failed to generate the report', e.__str__())


class IrisMakeMdReport:
    """
    Generates a MD report for the case
    """

    def __init__(self, tmp_dir, report_id, caseid, safe_mode=False):
        self._tmp = tmp_dir
        self._report_id = report_id
        self._caseid = caseid
        self.safe_mode = safe_mode

    def generate_md_report(self, doc_type):
        case_info = _get_case_info_according_to_type(self._caseid, doc_type)
        if case_info is None:
            track_activity('failed to generate report')
            raise BusinessProcessingError('Unknown report type')

        # Get file extension
        report = CaseTemplateReport.query.filter(
            CaseTemplateReport.id == self._report_id).first()

        _, report_format = os.path.splitext(report.internal_reference)

        # Prepare report name
        name = build_report_filename(report.naming_format, str(report_format),
                                     _naming_substitutions(case_info))

        # Build output file
        output_file_path = resolve_output_path(self._tmp, name)

        try:
            env = IrisJinjaEnv()
            env.filters = app.jinja_env.filters

            template_path = os.path.join(app.config['TEMPLATES_PATH'], report.internal_reference)
            with open(template_path, 'r', encoding="utf-8") as template_file:
                template = env.from_string(template_file.read())

            output_text = template.render(case_info)

            with open(output_file_path, 'w', encoding="utf-8") as html_file:
                html_file.write(output_text)

        except Exception as e:
            log.exception(f'Error while generating report: {e}')
            track_activity('failed to generate report')
            raise BusinessProcessingError('Failed to generate the report', e.__str__())

        return output_file_path
