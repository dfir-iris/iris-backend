#  IRIS Source Code
#  Copyright (C) 2026 - DFIR-IRIS
#  contact@dfir-iris.org

"""Business-layer re-exports for case-templates persistence."""

from app.datamgmt.manage.manage_case_templates_db import delete_case_template_by_id
from app.datamgmt.manage.manage_case_templates_db import get_case_template_by_id
from app.datamgmt.manage.manage_case_templates_db import validate_case_template
from app.models.errors import BusinessProcessingError

# `case_templates.id` is a Postgres integer: anything larger can't be a
# template, and querying for it fails instead of finding nothing.
_MAXIMUM_IDENTIFIER = 2 ** 31 - 1


def case_templates_check_exists(case_template_id):
    """Raise BusinessProcessingError unless `case_template_id` names a case template.

    None, 0 and '' mean no template, as the escalations read them. Callers check
    before changing anything: the escalations only found out about a missing
    template after creating the case, and then failed on it."""
    if case_template_id is None or case_template_id == 0 or case_template_id == '':
        return
    if isinstance(case_template_id, bool) or not isinstance(case_template_id, (int, str)):
        raise BusinessProcessingError(f'Invalid Case template ID {case_template_id}')
    try:
        identifier = int(case_template_id)
    except ValueError:
        raise BusinessProcessingError(f'Invalid Case template ID {case_template_id}')
    if not 0 < identifier <= _MAXIMUM_IDENTIFIER or get_case_template_by_id(identifier) is None:
        raise BusinessProcessingError(f'Invalid Case template ID {case_template_id}')


__all__ = [
    'case_templates_check_exists',
    'delete_case_template_by_id',
    'get_case_template_by_id',
    'validate_case_template',
]
