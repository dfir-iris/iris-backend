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

"""The IOCs and assets a request links to, by id: an asset's
`ioc_links`, an event's `event_assets` and `event_iocs`.

Each id must be an IOC (an asset) of the case, or the request is
refused before anything is written. An id of another case and an id
that does not exist get the same answer, so the check tells nothing
about the other cases. One query per kind, on the ids sent only.
"""

from app.datamgmt.case.case_assets_db import get_case_asset_ids
from app.datamgmt.case.case_iocs_db import get_case_ioc_ids
from app.models.errors import BusinessProcessingError


def case_links_check_iocs(case_identifier, ioc_ids, field) -> list[int]:
    """`ioc_ids` as integers, each once, in their order; raise unless
    every one is an IOC of the case."""
    ids = _parse_ids(ioc_ids, field)
    _refuse_missing(ids, get_case_ioc_ids(case_identifier, ids), field, 'IOCs')
    return ids


def case_links_check_assets(case_identifier, asset_ids, field) -> list[int]:
    """`asset_ids` as integers, each once, in their order; raise unless
    every one is an asset of the case."""
    ids = _parse_ids(asset_ids, field)
    _refuse_missing(ids, get_case_asset_ids(case_identifier, ids), field, 'assets')
    return ids


def _refuse(message, field):
    # The message in `data` too: some routes only send `data` back
    raise BusinessProcessingError(message, data={field: [message]})


def _parse_ids(values, field):
    """Integers, or strings of digits (the web app sends those)."""
    if not isinstance(values, (list, tuple)):
        _refuse(f'{field} must be a list of integers', field)
    ids = []
    seen = set()
    for value in values:
        if isinstance(value, str) and value.isascii() and value.isdigit():
            try:
                value = int(value)
            except ValueError:
                # Past the digits Python converts: no id of the case
                _refuse(f'{field} must be a list of integers', field)
        elif isinstance(value, float) and value.is_integer():
            value = int(value)
        if not isinstance(value, int) or isinstance(value, bool):
            _refuse(f'{field} must be a list of integers', field)
        if value not in seen:
            seen.add(value)
            ids.append(value)
    return ids


def _refuse_missing(ids, found, field, kind):
    missing = [str(object_id) for object_id in ids if object_id not in found]
    if missing:
        _refuse(f'{field} must reference {kind} of this case (not found in it: {", ".join(missing)})', field)
