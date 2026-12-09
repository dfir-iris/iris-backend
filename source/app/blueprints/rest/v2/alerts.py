#  IRIS Source Code
#  Copyright (C) 2024 - DFIR-IRIS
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

from flask import Blueprint
from flask import session
from flask import request
from flask import Response
from marshmallow.exceptions import ValidationError

from app.blueprints.access_controls import ac_api_requires
from app.blueprints.access_controls import ac_current_user_has_customer_access
from app.blueprints.access_controls import ac_fast_check_current_user_has_case_access
from app.blueprints.access_controls import ac_current_user_has_permission
from app.blueprints.rest.api_doc import api_doc
from app.blueprints.rest.endpoints import response_api_success
from app.blueprints.rest.endpoints import response_api_paginated
from app.blueprints.rest.endpoints import response_api_error
from app.blueprints.rest.endpoints import response_api_created
from app.blueprints.rest.endpoints import response_api_not_found
from app.blueprints.rest.endpoints import response_api_deleted
from app.blueprints.rest.parsing import parse_comma_separated_identifiers
from app.blueprints.rest.v2.alerts_routes.assets import alerts_assets_blueprint
from app.blueprints.rest.v2.alerts_routes.comments import alerts_comments_blueprint
from app.blueprints.rest.v2.alerts_routes.dim_hooks import alerts_dim_hooks_blueprint
from app.blueprints.rest.v2.alerts_routes.investigation_progress import alerts_investigation_progress_blueprint
from app.blueprints.rest.v2.alerts_routes.iocs import alerts_iocs_blueprint
from app.blueprints.iris_user import iris_current_user
from app.business.alerts import ALERT_SORT_COLUMNS
from app.business.alerts import alerts_search
from app.business.alerts import alerts_search_grouped
from app.business.alerts import alerts_search_vocabulary
from app.business.alerts import alerts_create
from app.business.alerts import alerts_get
from app.business.alerts import alerts_load_for_display
from app.business.alerts import alerts_observables_summary
from app.business.alerts import alerts_update
from app.business.alerts import alerts_delete
from app.business.alerts import alerts_get_related
from app.business.alerts import alerts_escalate
from app.business.alerts import alerts_merge
from app.business.alerts import alerts_unmerge
from app.business.alerts import alerts_batch_escalate
from app.business.alerts import alerts_batch_merge
from app.business.alerts_filters import alert_filter_add
from app.business.alerts_filters import alert_filter_get
from app.business.alerts_filters import alert_filter_update
from app.business.alerts_filters import alert_filter_delete
from app.business.alerts_filters import alert_filter_list
from app.business.alerts import get_alert_by_id
from app.models.authorization import CaseAccessLevel
from app.models.authorization import Permissions
from app.schema.marshables import AlertSchema
from app.schema.marshables import AlertClusterSchema
from app.schema.marshables import CaseSchema
from app.schema.marshables import IocSchema
from app.schema.marshables import CaseAssetsSchema
from app.schema.marshables import SavedFilterSchema
from app.models.errors import BusinessProcessingError
from app.models.errors import ObjectNotFoundError
from app.models.errors import SearchQueryError

import copy


# Fields that must be immutable on alert update. See GHSA-8hwq-v6vm-9grr
# / SBA-ADV-20260128-05 / CWE-863 — re-attributing alert_customer_id lets
# a user with write access to one tenant move an alert under a tenant they
# cannot see; alert_id is the primary key; alert_creation_time is audit
# integrity (set once at creation).
_ALERT_READONLY_UPDATE_FIELDS = frozenset({
    'alert_id',
    'alert_customer_id',
    'alert_creation_time',
})


def _strip_readonly_alert_fields(payload):
    if not isinstance(payload, dict):
        return payload
    return {k: v for k, v in payload.items() if k not in _ALERT_READONLY_UPDATE_FIELDS}


# Free-text fields that can run to kilobytes. The history records that
# they were edited, not what they were edited to — spelling a whole
# alert body into an activity line is unreadable and pointless.
_ALERT_OPAQUE_ACTIVITY_FIELDS = frozenset({
    'alert_content',
    'alert_note',
    'alert_description',
})


def _alert_update_activity(pristine_alert, request_data):
    """Describe what an alert update actually changed, for the history.

    Only fields whose value really moved are reported: clients (the web
    UI included) PUT the whole form back, so comparing against the
    pristine copy is what keeps "updated alert" from listing every field
    on the dialog on every save.
    """
    activity_data = []

    for key, value in request_data.items():
        old_value = getattr(pristine_alert, key, None)

        # The payload carries JSON scalars while the model holds native
        # types, so 3 and "3" have to compare equal here or an untouched
        # select would be reported as a change on every save.
        if type(old_value) is int:
            old_value = str(old_value)
        if type(value) is int:
            value = str(value)

        if old_value == value:
            continue

        if key in _ALERT_OPAQUE_ACTIVITY_FIELDS:
            activity_data.append(f'"{key}"')
        else:
            activity_data.append(f'"{key}" from "{old_value}" to "{value}"')

    return activity_data


_ALERT_OBSERVABLE_FIELDS = ('assets', 'iocs')


class _AlertsObservablesSummaryDump:
    """Dumps alerts as `AlertSchema` does, except that `assets` and `iocs`
    hold only the first few of each, next to `assets_count` and
    `iocs_count`. Stands in for the schema of a listing searched with
    `include_observables=False`, the alerts' own observables being left
    unloaded.

    `fields` restricts the dump as it does `AlertSchema(only=...)`; the
    observables and their counts are only added when it names them.
    """

    def __init__(self, fields):
        self._observables = _ALERT_OBSERVABLE_FIELDS
        self._schema = AlertSchema(exclude=_ALERT_OBSERVABLE_FIELDS)
        if fields:
            try:
                self._schema = AlertSchema(only=[field for field in fields if field not in _ALERT_OBSERVABLE_FIELDS])
                self._observables = tuple(field for field in _ALERT_OBSERVABLE_FIELDS if field in fields)
            except Exception:
                pass
        self._assets_schema = CaseAssetsSchema(exclude=['alerts'], many=True)
        self._iocs_schema = IocSchema(many=True)

    def dump(self, alerts, many=False):
        listed = list(alerts) if many else [alerts]
        dumped = self._schema.dump(listed, many=True)

        if self._observables:
            summary = alerts_observables_summary([alert.alert_id for alert in listed])
            for alert, data in zip(listed, dumped):
                observables = summary[alert.alert_id]
                if 'assets' in self._observables:
                    data['assets'] = self._assets_schema.dump(observables['assets'])
                    data['assets_count'] = observables['assets_count']
                if 'iocs' in self._observables:
                    data['iocs'] = self._iocs_schema.dump(observables['iocs'])
                    data['iocs_count'] = observables['iocs_count']

        return dumped if many else dumped[0]


class AlertsOperations:

    def __init__(self):
        self._schema = AlertSchema()

    def _search_arguments(self):
        """Parse the alert-list query string into `alerts_search` kwargs.

        Shared with the cluster-grouped listing so the two accept exactly
        the same filters. Raises `ValueError` with a client-facing message
        on a malformed list parameter; returns `(arguments, fields)`.
        """
        alert_ids_str = request.args.get('alert_ids')
        alert_ids = None
        if alert_ids_str:
            try:

                alert_ids = parse_comma_separated_identifiers(alert_ids_str)

            except ValueError:
                raise ValueError('Invalid alert id')

        alert_assets_str = request.args.get('alert_assets')
        alert_assets = None
        if alert_assets_str:
            try:
                alert_assets = [str(alert_asset)
                                for alert_asset in alert_assets_str.split(',')]

            except ValueError:
                raise ValueError('Invalid alert asset')

        alert_iocs_str = request.args.get('alert_iocs')
        alert_iocs = None
        if alert_iocs_str:
            try:
                alert_iocs = [str(alert_ioc)
                              for alert_ioc in alert_iocs_str.split(',')]

            except ValueError:
                raise ValueError('Invalid alert ioc')

        observables = request.args.get('observables', 'full')
        if observables not in ('full', 'summary'):
            raise ValueError('Invalid observables mode, expected full or summary')

        fields_str = request.args.get('fields')
        if fields_str:
            # Split into a list
            fields = [field.strip() for field in fields_str.split(',') if field.strip()]
        else:
            fields = None

        user_identifier_filter = iris_current_user.id
        if ac_current_user_has_permission(Permissions.server_administrator):
            user_identifier_filter = None

        arguments = {
            'start_date': request.args.get('creation_start_date'),
            'end_date': request.args.get('creation_end_date'),
            'source_start_date': request.args.get('source_start_date'),
            'source_end_date': request.args.get('source_end_date'),
            'title': request.args.get('alert_title'),
            'description': request.args.get('alert_description'),
            'status': request.args.get('alert_status_id', type=int),
            'severity': request.args.get('alert_severity_id', type=int),
            'owner': request.args.get('alert_owner_id', type=int),
            'source': request.args.get('alert_source'),
            'tags': request.args.get('alert_tags'),
            'case_identifier': request.args.get('case_id', type=int),
            'customer_identifier': request.args.get('alert_customer_id'),
            'classification': request.args.get('alert_classification_id', type=int),
            'alert_identifiers': alert_ids,
            'assets': alert_assets,
            'iocs': alert_iocs,
            'resolution_status': request.args.get('alert_resolution_id', type=int),
            'source_reference': request.args.get('source_reference'),
            'alert_source_ref': request.args.get('alert_source_ref'),
            'custom_conditions': request.args.get('custom_conditions'),
            'user_identifier_filter': user_identifier_filter,
            'page': request.args.get('page', 1, type=int),
            'per_page': request.args.get('per_page', 10, type=int),
            'sort': request.args.get('sort'),
            'cluster_identifier': request.args.get('cluster_id', type=int),
            # Unrecognised columns fall back to the event time rather than
            # erroring, so an older client that never sends `order_by`
            # keeps the ordering it has always had.
            'order_by': request.args.get('order_by'),
            'query': request.args.get('query'),
            # The caller, for `owner:me`. Not `user_identifier_filter`,
            # which a server administrator has none of.
            'query_user_identifier': iris_current_user.id,
            # `summary` leaves the alerts' assets and IOCs unloaded, the
            # listing then carries the first few of each and their counts.
            'include_observables': observables == 'full',
        }

        return arguments, fields

    def _alert_schema_for(self, fields, include_observables=True):
        if not include_observables:
            return _AlertsObservablesSummaryDump(fields)
        if not fields:
            return self._schema
        try:
            return AlertSchema(only=fields)
        except Exception:
            return self._schema

    def search(self):
        try:
            arguments, fields = self._search_arguments()
        except ValueError as e:
            return response_api_error(str(e))

        try:
            filtered_alerts = alerts_search(**arguments)
        except SearchQueryError as e:
            return response_api_error(e.get_message(), data=e.get_data())

        if filtered_alerts is None:
            return response_api_error('Filtering error')

        return response_api_paginated(
            self._alert_schema_for(fields, arguments['include_observables']), filtered_alerts
        )

    def search_grouped(self):
        """Alert list where each alert cluster collapses to a single row.

        Same filters and envelope shape as `search`, but `data` holds
        queue units rather than alerts: `{kind: 'cluster', cluster, alerts,
        alerts_total, alerts_truncated}` or `{kind: 'alert', alert}`. An
        alert inside a cluster is only ever reachable through that cluster,
        and `total`/`last_page` count units so a big cluster no longer
        swallows a whole page.
        """
        try:
            arguments, fields = self._search_arguments()
        except ValueError as e:
            return response_api_error(str(e))

        try:
            grouped = alerts_search_grouped(**arguments)
        except SearchQueryError as e:
            return response_api_error(e.get_message(), data=e.get_data())

        if grouped is None:
            return response_api_error('Filtering error')

        alert_schema = self._alert_schema_for(fields, arguments['include_observables'])
        cluster_schema = AlertClusterSchema()

        # Every alert of the page dumped at once, so that a summary
        # listing gathers their observables in one go rather than per row.
        page_alerts = []
        for item in grouped['items']:
            if item['kind'] == 'cluster':
                page_alerts.extend(item['alerts'])
            else:
                page_alerts.append(item['alert'])
        dumped_alerts = iter(alert_schema.dump(page_alerts, many=True))

        data = []
        for item in grouped['items']:
            if item['kind'] == 'cluster':
                data.append({
                    'kind': 'cluster',
                    'cluster': cluster_schema.dump(item['cluster']),
                    'alerts': [next(dumped_alerts) for _alert in item['alerts']],
                    'alerts_total': item['alerts_total'],
                    'alerts_truncated': item['alerts_truncated'],
                })
            else:
                data.append({
                    'kind': 'alert',
                    'alert': next(dumped_alerts),
                })

        return response_api_success({
            'total': grouped['total'],
            'total_alerts': grouped['total_alerts'],
            'data': data,
            'last_page': grouped['pages'],
            'current_page': grouped['page'],
            'next_page': grouped['next_page'],
        })

    def create(self):
        request_data = request.get_json()
        iocs_list = request_data.pop('alert_iocs', [])
        ioc_schema = IocSchema()
        iocs = ioc_schema.load(iocs_list, many=True, partial=True)

        assets_list = request_data.pop('alert_assets', [])
        asset_schema = CaseAssetsSchema()
        assets = asset_schema.load(assets_list, many=True, partial=True)

        try:
            alert = self._schema.load(request_data)
            result = alerts_create(alert, iocs, assets)

            if not ac_current_user_has_customer_access(result.alert_customer_id):
                return response_api_error('User not entitled to create alerts for the client')
            return response_api_created(self._schema.dump(alerts_load_for_display(result)))

        except ValidationError as e:
            return response_api_error('Data error', data=e.messages)

        except BusinessProcessingError as e:
            return response_api_error(e.get_message(), data=e.get_data())

    def read(self, identifier):

        try:
            alert = alerts_get(
                iris_current_user,
                (session.get('permissions') or 0),
                identifier,
                fallback_customer_access=ac_current_user_has_customer_access
            )
            return response_api_success(self._schema.dump(alerts_load_for_display(alert)))

        except ObjectNotFoundError:
            return response_api_not_found()

    def get_related_alerts(self, identifier):

        try:
            alert = alerts_get(
                iris_current_user,
                (session.get('permissions') or 0),
                identifier,
                fallback_customer_access=ac_current_user_has_customer_access
            )

            open_alerts = request.args.get('open-alerts', 'false').lower() == 'true'
            closed_alerts = request.args.get('closed-alerts', 'false').lower() == 'true'

            open_cases_arg = request.args.get('open-cases')
            closed_cases_arg = request.args.get('closed-cases')

            if open_cases_arg is None and closed_cases_arg is None:
                open_cases = True
                closed_cases = True
            else:
                open_cases = (open_cases_arg or 'false').lower() == 'true'
                closed_cases = (closed_cases_arg or 'false').lower() == 'true'

            days_back = request.args.get('days-back', 180, type=int)
            number_of_results = request.args.get('number-of-nodes', 100, type=int)

            if number_of_results < 0:
                number_of_results = 100
            if days_back < 0:
                days_back = 180

            similar_alerts = alerts_get_related(
                iris_current_user,
                alert,
                open_alerts,
                closed_alerts,
                open_cases,
                closed_cases,
                days_back,
                number_of_results
            )

            return response_api_success(similar_alerts)

        except ObjectNotFoundError:
            return response_api_not_found()

    def update(self, identifier):
        try:
            alert = alerts_get(
                iris_current_user,
                (session.get('permissions') or 0),
                identifier,
                fallback_customer_access=ac_current_user_has_customer_access
            )
            pristine_alert = copy.copy(alert)  # shallow copy for ongoing comparison
            # Drop fields the caller must not be allowed to change on update
            # (GHSA-8hwq-v6vm-9grr / SBA-ADV-20260128-05 / CWE-863). The
            # customer_id is the worst: re-attributing an alert to a
            # customer the caller cannot see hides it from the rightful
            # owner and plants it under another tenant's view.
            request_data = _strip_readonly_alert_fields(request.get_json())
            # Built before the schema load: `load(instance=alert)` mutates
            # the alert in place, and `pristine_alert` is only a shallow
            # copy, so its scalars are the pre-update values right up
            # until that call.
            activity_data = _alert_update_activity(pristine_alert, request_data)
            updated_alert = self._schema.load(request_data, instance=alert, partial=True)

            # Touching an unowned alert claims it — but only when the
            # caller left the owner out. An explicit `null` (or the legacy
            # `-1`) is a request to unassign and must be honoured as such.
            if 'alert_owner_id' not in request_data and updated_alert.alert_owner_id is None:
                updated_alert.alert_owner_id = iris_current_user.id

            if request_data.get('alert_owner_id') == "-1" or request_data.get('alert_owner_id') == -1:
                updated_alert.alert_owner_id = None
            result = alerts_update(pristine_alert, updated_alert, activity_data)
            return response_api_success(self._schema.dump(alerts_load_for_display(result)))

        except ValidationError as e:
            return response_api_error('Data error', data=e.messages)

        except ObjectNotFoundError:
            return response_api_not_found()

    def delete(self, identifier):
        try:
            alert = alerts_get(
                iris_current_user,
                (session.get('permissions') or 0),
                identifier,
                fallback_customer_access=ac_current_user_has_customer_access
            )
            alerts_delete(alert)
            return response_api_deleted()

        except ObjectNotFoundError:
            return response_api_not_found()


alerts_blueprint = Blueprint('alerts_rest_v2', __name__, url_prefix='/alerts')
alerts_blueprint.register_blueprint(alerts_comments_blueprint)
alerts_blueprint.register_blueprint(alerts_dim_hooks_blueprint)
alerts_blueprint.register_blueprint(alerts_investigation_progress_blueprint)
alerts_blueprint.register_blueprint(alerts_iocs_blueprint)
alerts_blueprint.register_blueprint(alerts_assets_blueprint)

alerts_operations = AlertsOperations()

# Paging, ordering and the search expression — the scalar filter params
# both list routes accept are the ones `_search_arguments` reads, and are
# too many to be worth duplicating here.
_ALERT_QUERY_PARAM_DESCRIPTION = (
    'Lucene-style search expression, ANDed with every other filter. '
    "Fields are friendly aliases resolved server-side — `status:Closed`, "
    '`severity:>=High`, `owner:me`, `asset:*.corp.local`, '
    '`created:>now-24h`, `context.rule_name:"brute force"`, `is:open`. '
    'Supports AND / OR / NOT (or `-`), parentheses, quoted phrases, '
    'ranges `[a TO b]` / `{a TO b}` and `*` / `?` wildcards. A bare term '
    'searches title, description, source, reference, tags and note. '
    'GET /alerts/search-schema lists every alias. A malformed expression '
    'returns 400 with the character offset in `data.position`.'
)

_ALERT_LIST_SORT_PARAMS = [
    ('page', 'integer', 'Page number (default 1)'),
    ('per_page', 'integer', 'Page size (default 10)'),
    ('order_by', 'string',
     'Column to sort by: ' + ', '.join(ALERT_SORT_COLUMNS) + " (default 'event_time')"),
    ('sort', 'string', "Sort direction: 'asc' or 'desc' (default 'asc')"),
    ('query', 'string', _ALERT_QUERY_PARAM_DESCRIPTION),
    ('alert_source_ref', 'string', 'Exact, case-sensitive match for the alert source reference'),
    ('observables', 'string',
     "'full' (default) lists every asset and IOC of each alert; 'summary' "
     'only the first ten of each, with their totals in `assets_count` and '
     '`iocs_count`'),
]


@alerts_blueprint.get('')
@ac_api_requires(Permissions.alerts_read)
@api_doc(response=AlertSchema, response_shape='paginated', tags=['Alerts'],
         summary='List alerts',
         query_params=_ALERT_LIST_SORT_PARAMS)
def alerts_list_route() -> Response:
    return alerts_operations.search()


# No conflict with `/<int:identifier>` below: the `int` converter cannot
# match 'grouped', so declaration order between the two is irrelevant.
@alerts_blueprint.get('/grouped')
@ac_api_requires(Permissions.alerts_read)
@api_doc(tags=['Alerts'],
         summary='List alerts with clustered alerts collapsed into their cluster',
         query_params=_ALERT_LIST_SORT_PARAMS)
def alerts_grouped_list_route() -> Response:
    return alerts_operations.search_grouped()


# Declared before `/<int:identifier>` for readability only — the `int`
# converter cannot match 'search-schema', so order is irrelevant.
@alerts_blueprint.get('/search-schema')
@ac_api_requires(Permissions.alerts_read)
@api_doc(tags=['Alerts'],
         summary='List the fields the alert search expression understands')
def alerts_search_schema_route() -> Response:
    """The vocabulary behind the `query` parameter.

    Autocomplete reads this rather than carrying its own copy of the
    alias list, so a field the backend gained is offered by the client
    without a frontend release. Values are *not* included: they are
    tenant-scoped rows, and the client already loads the ones it can see.
    """
    return response_api_success({'fields': alerts_search_vocabulary()})


@alerts_blueprint.post('')
@ac_api_requires(Permissions.alerts_write)
@api_doc(request=AlertSchema, response=AlertSchema, response_shape='created',
         tags=['Alerts'], summary='Create an alert')
def create_alert():
    return alerts_operations.create()


@alerts_blueprint.get('/<int:identifier>')
@ac_api_requires(Permissions.alerts_read)
@api_doc(response=AlertSchema, tags=['Alerts'], summary='Get an alert')
def get_alert(identifier):
    return alerts_operations.read(identifier)


@alerts_blueprint.put('/<int:identifier>')
@ac_api_requires(Permissions.alerts_write)
@api_doc(request=AlertSchema, response=AlertSchema, tags=['Alerts'],
         summary='Update an alert')
def update_alert(identifier):
    return alerts_operations.update(identifier)


@alerts_blueprint.delete('/<int:identifier>')
@ac_api_requires(Permissions.alerts_delete)
@api_doc(response_shape='deleted', tags=['Alerts'], summary='Delete an alert')
def delete_alert(identifier):
    return alerts_operations.delete(identifier)


@alerts_blueprint.get('/<int:identifier>/related-alerts')
@ac_api_requires(Permissions.alerts_read)
@api_doc(tags=['Alerts'], summary='List related alerts')
def get_related_alerts(identifier):
    return alerts_operations.get_related_alerts(identifier)


@alerts_blueprint.post('/escalate/<int:identifier>')
@ac_api_requires(Permissions.alerts_write)
@api_doc(response=CaseSchema, tags=['Alerts'], summary='Escalate an alert to a case')
def escalate_alert(identifier):
    alert = get_alert_by_id(identifier)
    if not alert:
        return response_api_not_found()

    if not ac_current_user_has_customer_access(alert.alert_customer_id):
        return response_api_error('User not entitled to escalate alerts for the client')

    data = request.get_json() or {}
    try:
        case = alerts_escalate(
            alert,
            iocs_import_list=data.get('iocs_import_list'),
            assets_import_list=data.get('assets_import_list'),
            note=data.get('note'),
            import_as_event=data.get('import_as_event'),
            case_tags=data.get('case_tags'),
            case_title=data.get('case_title'),
            case_template_id=data.get('case_template_id'),
        )
        return response_api_success(CaseSchema().dump(case))
    except BusinessProcessingError as e:
        return response_api_error(e.get_message(), data=e.get_data())


@alerts_blueprint.post('/merge/<int:identifier>')
@ac_api_requires(Permissions.alerts_write)
@api_doc(response=CaseSchema, tags=['Alerts'], summary='Merge an alert into a case')
def merge_alert(identifier):
    data = request.get_json() or {}
    target_case_id = data.get('target_case_id')
    if target_case_id is None:
        return response_api_error('No target case id provided')

    alert = get_alert_by_id(identifier)
    if not alert:
        return response_api_not_found()

    if not ac_current_user_has_customer_access(alert.alert_customer_id):
        return response_api_error('User not entitled to merge alerts for the client')
    if not ac_fast_check_current_user_has_case_access(target_case_id, [CaseAccessLevel.full_access]):
        return response_api_error('User not entitled to merge alerts for the case')

    try:
        case = alerts_merge(
            alert,
            target_case_id=target_case_id,
            iocs_import_list=data.get('iocs_import_list'),
            assets_import_list=data.get('assets_import_list'),
            note=data.get('note'),
            import_as_event=data.get('import_as_event'),
            case_tags=data.get('case_tags'),
        )
        return response_api_success(CaseSchema().dump(case))
    except ObjectNotFoundError:
        return response_api_not_found()
    except BusinessProcessingError as e:
        return response_api_error(e.get_message(), data=e.get_data())


@alerts_blueprint.post('/unmerge/<int:identifier>')
@ac_api_requires(Permissions.alerts_write)
@api_doc(response=AlertSchema, tags=['Alerts'], summary='Unmerge an alert from a case')
def unmerge_alert(identifier):
    data = request.get_json() or {}
    target_case_id = data.get('target_case_id')
    if target_case_id is None:
        return response_api_error('No target case id provided')

    alert = get_alert_by_id(identifier)
    if not alert:
        return response_api_not_found()

    if not ac_current_user_has_customer_access(alert.alert_customer_id):
        return response_api_error('User not entitled to unmerge alerts for the client')
    if not ac_fast_check_current_user_has_case_access(target_case_id, [CaseAccessLevel.full_access]):
        return response_api_error('User not entitled to unmerge alerts for the case')

    try:
        alert, _message = alerts_unmerge(alert, target_case_id=target_case_id)
        return response_api_success(AlertSchema().dump(alert))
    except ObjectNotFoundError:
        return response_api_not_found()
    except BusinessProcessingError as e:
        return response_api_error(e.get_message(), data=e.get_data())


@alerts_blueprint.post('/batch/escalate')
@ac_api_requires(Permissions.alerts_write)
@api_doc(response=CaseSchema, tags=['Alerts'], summary='Escalate a batch of alerts to a case')
def batch_escalate_alerts():
    data = request.get_json() or {}
    alert_ids_raw = data.get('alert_ids')
    if not alert_ids_raw:
        return response_api_error('No alert ids provided')

    try:
        alert_ids = parse_comma_separated_identifiers(alert_ids_raw)
    except ValueError:
        return response_api_error('Invalid alert id')

    # Customer-access gate for every requested alert. The legacy route did
    # this inside the loop; hoisting it here keeps the business layer clean
    # and prevents partial escalation before permission denial.
    for alert_id in alert_ids:
        alert = get_alert_by_id(alert_id)
        if alert and not ac_current_user_has_customer_access(alert.alert_customer_id):
            return response_api_error('User not entitled to escalate alerts for the client')

    try:
        case = alerts_batch_escalate(
            alert_ids,
            iocs_import_list=data.get('iocs_import_list'),
            assets_import_list=data.get('assets_import_list'),
            note=data.get('note'),
            import_as_event=data.get('import_as_event'),
            case_tags=data.get('case_tags'),
            case_title=data.get('case_title'),
            case_template_id=data.get('case_template_id'),
        )
        return response_api_success(CaseSchema().dump(case))
    except BusinessProcessingError as e:
        return response_api_error(e.get_message(), data=e.get_data())


@alerts_blueprint.post('/batch/merge')
@ac_api_requires(Permissions.alerts_write)
@api_doc(response=CaseSchema, tags=['Alerts'], summary='Merge a batch of alerts into a case')
def batch_merge_alerts():
    data = request.get_json() or {}
    target_case_id = data.get('target_case_id')
    if target_case_id is None:
        return response_api_error('No target case id provided')

    alert_ids_raw = data.get('alert_ids')
    if not alert_ids_raw:
        return response_api_error('No alert ids provided')

    try:
        alert_ids = parse_comma_separated_identifiers(alert_ids_raw)
    except ValueError:
        return response_api_error('Invalid alert id')

    if not ac_fast_check_current_user_has_case_access(target_case_id, [CaseAccessLevel.full_access]):
        return response_api_error('User not entitled to merge alerts for the case')

    for alert_id in alert_ids:
        alert = get_alert_by_id(alert_id)
        if alert and not ac_current_user_has_customer_access(alert.alert_customer_id):
            return response_api_error('User not entitled to merge alerts for the client')

    try:
        case = alerts_batch_merge(
            alert_ids,
            target_case_id=target_case_id,
            iocs_import_list=data.get('iocs_import_list'),
            assets_import_list=data.get('assets_import_list'),
            note=data.get('note'),
            import_as_event=data.get('import_as_event'),
            case_tags=data.get('case_tags'),
        )
        return response_api_success(CaseSchema().dump(case))
    except ObjectNotFoundError:
        return response_api_not_found()
    except BusinessProcessingError as e:
        return response_api_error(e.get_message(), data=e.get_data())


# ---------------------------------------------------------------------------
# Saved alert filters — previously mounted at /api/v2/alerts-filters. Moved
# under /api/v2/alerts/filters so the entire alert surface lives under a
# single prefix.
# ---------------------------------------------------------------------------


class AlertsFiltersOperations:
    def __init__(self):
        self._schema = SavedFilterSchema()
        self._schema_many = SavedFilterSchema(many=True)

    def _load(self, request_data, **kwargs):
        return self._schema.load(request_data, **kwargs)

    def create(self):
        request_data = request.get_json()
        request_data['created_by'] = iris_current_user.id

        try:
            new_saved_filter = self._load(request_data)
            alert_filter_add(new_saved_filter)
            return response_api_created(self._schema.dump(new_saved_filter))
        except ValidationError as e:
            return response_api_error('Data error', e.messages)
        except BusinessProcessingError as e:
            return response_api_error(e.get_message(), data=e.get_data())

    def list(self):
        try:
            filter_type = request.args.get('filter_type', 'alerts')
            include_public = request.args.get('include_public', '1') == '1'

            items = alert_filter_list(
                iris_current_user,
                filter_type=filter_type,
                include_public=include_public,
            )
            return response_api_success(self._schema_many.dump(items))
        except BusinessProcessingError as e:
            return response_api_error(e.get_message(), data=e.get_data())

    def get(self, identifier):
        try:
            saved_filter = alert_filter_get(iris_current_user, identifier)
            return response_api_success(self._schema.dump(saved_filter))
        except ObjectNotFoundError:
            return response_api_not_found()
        except BusinessProcessingError as e:
            return response_api_error(e.get_message(), data=e.get_data())

    def put(self, identifier):
        request_data = request.get_json() or {}
        # Pin the owner so a client can't move a filter under another user via
        # mass-assignment. See the notes in the original alerts_filters module.
        request_data['created_by'] = iris_current_user.id

        try:
            saved_filter = alert_filter_get(iris_current_user, identifier)
            if saved_filter.created_by != iris_current_user.id:
                return response_api_not_found()
            new_saved_filter = self._load(request_data, instance=saved_filter, partial=True)
            alert_filter_update()
            return response_api_success(self._schema.dump(new_saved_filter))
        except ValidationError as e:
            return response_api_error('Data error', data=e.messages)
        except ObjectNotFoundError:
            return response_api_not_found()
        except BusinessProcessingError as e:
            return response_api_error(e.get_message(), data=e.get_data())

    @staticmethod
    def delete(identifier):
        try:
            saved_filter = alert_filter_get(iris_current_user, identifier)
            if saved_filter.created_by != iris_current_user.id:
                return response_api_not_found()
            alert_filter_delete(saved_filter)
            return response_api_deleted()
        except ObjectNotFoundError:
            return response_api_not_found()
        except BusinessProcessingError as e:
            return response_api_error(e.get_message(), data=e.get_data())


alerts_filters_blueprint = Blueprint('alerts_filters_rest_v2', __name__, url_prefix='/filters')
alerts_filters_operations = AlertsFiltersOperations()


@alerts_filters_blueprint.post('')
@ac_api_requires()
@api_doc(request=SavedFilterSchema, response=SavedFilterSchema, response_shape='created',
         tags=['Alerts'], summary='Create a saved alert filter')
def create_alert_filter():
    return alerts_filters_operations.create()


@alerts_filters_blueprint.get('')
@ac_api_requires()
@api_doc(response=SavedFilterSchema, tags=['Alerts'], summary='List saved alert filters')
def list_alert_filters():
    return alerts_filters_operations.list()


@alerts_filters_blueprint.get('/<int:identifier>')
@ac_api_requires()
@api_doc(response=SavedFilterSchema, tags=['Alerts'], summary='Get a saved alert filter')
def get_alert_filter(identifier):
    return alerts_filters_operations.get(identifier)


@alerts_filters_blueprint.put('/<int:identifier>')
@ac_api_requires()
@api_doc(request=SavedFilterSchema, response=SavedFilterSchema, tags=['Alerts'],
         summary='Update a saved alert filter')
def update_alert_filter(identifier):
    return alerts_filters_operations.put(identifier)


@alerts_filters_blueprint.delete('/<int:identifier>')
@ac_api_requires()
@api_doc(response_shape='deleted', tags=['Alerts'], summary='Delete a saved alert filter')
def delete_alert_filter(identifier):
    return alerts_filters_operations.delete(identifier)


alerts_blueprint.register_blueprint(alerts_filters_blueprint)
