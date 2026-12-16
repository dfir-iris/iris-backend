#  IRIS Source Code
#  Copyright (C) 2023 - DFIR-IRIS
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

from copy import deepcopy
import json
import re
from datetime import datetime
from datetime import timedelta
from typing import List
from typing import Optional
from typing import Tuple


_DATE_ONLY_RE = re.compile(r'^\d{4}-\d{2}-\d{2}$')

from sqlalchemy import desc
from sqlalchemy import asc
from sqlalchemy import exists
from sqlalchemy import func
from sqlalchemy import literal
from sqlalchemy import select
from sqlalchemy import tuple_
from sqlalchemy import union_all
from sqlalchemy import or_
from sqlalchemy import not_
from sqlalchemy import and_
from sqlalchemy.orm import aliased
from sqlalchemy.orm import make_transient
from sqlalchemy.orm import selectinload
from flask_sqlalchemy.pagination import Pagination

from app.logger import logger
from app.datamgmt.case.case_db import case_db_save
from app.db import db
from app.datamgmt.filtering import combine_conditions
from app.datamgmt.filtering import apply_custom_conditions
from app.datamgmt.lucene.query_compiler import compile_alert_query
from app.datamgmt.case.case_assets_db import create_asset
from app.datamgmt.case.case_assets_db import set_ioc_links
from app.datamgmt.case.case_assets_db import get_unspecified_analysis_status_id
from app.datamgmt.case.case_events_db import update_event_assets
from app.datamgmt.case.case_events_db import update_event_iocs
from app.datamgmt.case.case_iocs_db import add_ioc
from app.datamgmt.manage.manage_access_control_db import get_user_clients_id
from app.datamgmt.manage.manage_case_state_db import get_case_state_by_name
from app.datamgmt.manage.manage_case_templates_db import get_case_template_by_id
from app.datamgmt.manage.manage_case_templates_db import case_template_post_modifier
from app.datamgmt.states import update_timeline_state
from app.blueprints.iris_user import iris_current_user
from app.iris_engine.collab.mentions import build_mention_span
from app.iris_engine.collab.sync import collab_append_markdown
from app.iris_engine.utils.common import parse_bf_date_format
from app.models.cases import Cases
from app.models.models import EventCategory
from app.models.models import Tags
from app.models.assets import AssetsType, alert_assets_association, CaseAssets
from app.models.comments import Comments
from app.models.iocs import alert_iocs_association
from app.models.iocs import Ioc
from app.models.customers import Client
from app.models.alerts import Alert
from app.models.alerts import AlertStatus
from app.models.alerts import AlertCaseAssociation
from app.models.alert_clusters import AlertCluster
from app.models.alert_clusters import AlertClusterAssociation
from app.models.alerts import SimilarAlertsCache
from app.models.alerts import AlertResolutionStatus
from app.models.alerts import AlertSimilarity
from app.models.alerts import Severity
from app.models.authorization import User
from app.schema.marshables import EventSchema
from app.util import add_obj_history_entry
from app.datamgmt.db_operations import db_create, db_delete

relationship_model_map = {
    'owner': User,
    'severity': Severity,
    'status': AlertStatus,
    'customer': Client,
    'resolution_status': AlertResolutionStatus,
    'cases': Cases,
    'comments': Comments,
    'assets': CaseAssets,
    'iocs': Ioc
}


def db_list_all_alerts():
    """
    List all alerts in the database
    """
    return db.session.query(Alert).all()


def _parse_inclusive_date_range(start_raw, end_raw):
    """Parse a `[start, end]` filter pair and make the end bound inclusive
    when the caller sent a bare date (``YYYY-MM-DD`` with no time part).

    Historically the frontend appended ``T23:59:59`` to end dates before
    hitting the API so the underlying ``BETWEEN`` was inclusive of the
    terminal day. Direct API callers who send ``creation_end_date=2026-07-15``
    without that suffix were silently getting a zero-width range at
    midnight and thus no rows for the last day of their window. Here we
    detect the date-only shape and roll the end bound to the last
    microsecond of the day so both callers see the same result.

    Returns ``(None, None)`` when either bound is missing or fails to
    parse — matches the previous "silently drop the filter" behavior so
    callers who only pass one bound keep working.
    """
    if start_raw is None or end_raw is None:
        return None, None
    start_dt = parse_bf_date_format(start_raw)
    end_dt = parse_bf_date_format(end_raw)
    if not start_dt or not end_dt:
        return None, None
    if isinstance(end_raw, str) and _DATE_ONLY_RE.match(end_raw.strip()):
        end_dt = end_dt.replace(hour=23, minute=59, second=59, microsecond=999999)
    return start_dt, end_dt


def _alert_filter_conditions(
        start_date: str,
        end_date: str,
        source_start_date: str,
        source_end_date: str,
        title: str,
        description: str,
        status: int,
        severity: int,
        owner: int,
        source: str,
        tags: str,
        case_id: int,
        client: int,
        classification: int,
        alert_ids: List[int],
        assets: List[str],
        iocs: List[str],
        resolution_status: List[int],
        user_identifier: int | None,
        source_reference,
        # `cluster_id`:
        #   * positive int → alerts attached to that alert cluster
        #   * -1           → alerts NOT attached to any cluster
        #                    (analyst filter "orphans only")
        #   * None         → no filter
        cluster_id: int | None = None,
        query: str | None = None,
        query_user_identifier: int | None = None,
    ) -> list:
    """Every scalar/relationship filter the alert list supports, as a list
    of SQLAlchemy criteria. Shared by the flat listing and the
    cluster-grouped listing so the two can never drift apart — in
    particular so grouping never widens what a tenant can see.

    `query` is a search-bar expression. It compiles to exactly one more
    entry in this list, so it is ANDed with the tenancy predicate below
    like every other filter and no `OR` an analyst writes can widen what
    they see. `query_user_identifier` is the *caller*, which `owner:me`
    resolves against — not `user_identifier`, which is None for a server
    administrator precisely because they are not tenancy-restricted.
    """
    conditions = []

    start_date_dt, end_date_dt = _parse_inclusive_date_range(start_date, end_date)
    if start_date_dt and end_date_dt:
        conditions.append(Alert.alert_creation_time.between(start_date_dt, end_date_dt))

    source_start_dt, source_end_dt = _parse_inclusive_date_range(source_start_date, source_end_date)
    if source_start_dt and source_end_dt:
        conditions.append(Alert.alert_source_event_time.between(source_start_dt, source_end_dt))

    if title is not None:
        conditions.append(Alert.alert_title.ilike(f'%{title}%'))

    if description is not None:
        conditions.append(Alert.alert_description.ilike(f'%{description}%'))

    if status is not None:
        conditions.append(Alert.alert_status_id == status)

    if severity is not None:
        conditions.append(Alert.alert_severity_id == severity)

    if resolution_status is not None:
        if isinstance(resolution_status, list):
            conditions.append(not_(Alert.alert_resolution_status_id.in_(resolution_status)))
        else:
            conditions.append(Alert.alert_resolution_status_id == resolution_status)

    if source_reference is not None:
        conditions.append(Alert.alert_source_ref.like(f'%{source_reference}%'))

    if owner is not None:
        if owner == -1:
            conditions.append(Alert.alert_owner_id.is_(None))
        else:
            conditions.append(Alert.alert_owner_id == owner)

    if source is not None:
        conditions.append(Alert.alert_source.ilike(f'%{source}%'))

    if tags is not None:
        conditions.append(Alert.alert_tags.ilike(f"%{tags}%"))

    if client is not None:
        conditions.append(Alert.alert_customer_id == client)

    if alert_ids is not None:
        if isinstance(alert_ids, list):
            conditions.append(Alert.alert_id.in_(alert_ids))

    if classification is not None:
        conditions.append(Alert.alert_classification_id == classification)

    if case_id is not None:
        conditions.append(Alert.cases.any(AlertCaseAssociation.case_id == case_id))

    if cluster_id is not None:
        if cluster_id == -1:
            # Orphans: alerts with zero cluster memberships. Analyst
            # uses this to spot anything not yet triaged into an
            # alert cluster.
            conditions.append(~Alert.clusters.any())
        else:
            conditions.append(
                Alert.clusters.any(AlertClusterAssociation.cluster_id == cluster_id)
            )

    if assets is not None:
        if isinstance(assets, list):
            conditions.append(Alert.assets.any(CaseAssets.asset_name.in_(assets)))

    if iocs is not None:
        if isinstance(iocs, list):
            conditions.append(Alert.iocs.any(Ioc.ioc_value.in_(iocs)))

    if user_identifier is not None:
        clients_filters = get_user_clients_id(user_identifier)
        if clients_filters is not None:
            conditions.append(Alert.alert_customer_id.in_(clients_filters))

    compiled_query = compile_alert_query(query, query_user_identifier)
    if compiled_query is not None:
        conditions.append(compiled_query)

    return conditions


def _apply_alert_custom_conditions(query, conditions: list, custom_conditions):
    """Fold the generic condition-builder payload into `query`/`conditions`.

    Returns the updated `(query, conditions)` pair, or `None` when the
    payload is unusable — callers turn that into a "Filtering error".
    """
    if not custom_conditions:
        return query, conditions

    if isinstance(custom_conditions, str):
        try:
            custom_conditions = json.loads(custom_conditions)
        except Exception:
            logger.exception(f"Error parsing custom_conditions: {custom_conditions}")
            return None

    # `apply_custom_conditions` expects a *list* of nodes. Historically
    # legacy callers passed a flat list of leaves. The tree-shaped
    # payload the frontend condition builder produces has a group at
    # the root (`{"logic": "and"|"or", "conditions": [...]}`); wrap
    # it so the group's recursive branch fires and its `logic` is
    # honored, rather than iterating a dict and yielding stringified
    # keys.
    if isinstance(custom_conditions, dict) and 'conditions' in custom_conditions:
        custom_conditions = [custom_conditions]

    try:
        query, conditions_tmp = apply_custom_conditions(query, Alert, custom_conditions, relationship_model_map)
    except ValueError as e:
        logger.warning(f"Invalid custom_conditions: {e}")
        return None

    return query, conditions + list(conditions_tmp)


#: Columns the alert queue can be ordered by, as the API spells them.
#: Anything else falls back to the event time, which is what the queue
#: sorted on before it had column headers.
ALERT_SORT_COLUMNS = (
    'event_time',
    'creation_time',
    'title',
    'severity',
    'status',
    'customer_name',
    'owner',
)


def _alert_sort_expression(order_by: str | None):
    """Expression the alert queue is ordered by, for `order_by`.

    Related tables are reached with correlated scalar subqueries rather
    than joins: the alert query already carries whatever joins the
    filtering layer added, and stacking another one would either drop
    rows (an alert with no owner, under an inner join) or duplicate them.

    `correlate(Alert)` is not optional. Auto-correlation strips every
    FROM the enclosing query also selects from, so a custom condition on
    `status.*` / `customer.*` / `owner.*` — which `apply_custom_conditions`
    turns into a join on the very table being read here — would leave the
    subquery with no FROM at all and raise `InvalidRequestError`. Naming
    the one table to correlate keeps the join out of it.
    """
    if order_by == 'creation_time':
        return Alert.alert_creation_time

    if order_by == 'title':
        # Case-insensitive, so "zeek" doesn't sort ahead of "Zscaler".
        return func.lower(Alert.alert_title)

    if order_by == 'severity':
        # Severity ids run from least to most severe, so the id sorts the
        # way the names read — and costs no subquery.
        return Alert.alert_severity_id

    if order_by == 'status':
        return db.session.query(AlertStatus.status_name).filter(
            AlertStatus.status_id == Alert.alert_status_id
        ).correlate(Alert).scalar_subquery()

    if order_by == 'customer_name':
        return db.session.query(Client.name).filter(
            Client.client_id == Alert.alert_customer_id
        ).correlate(Alert).scalar_subquery()

    if order_by == 'owner':
        return db.session.query(User.user).filter(
            User.id == Alert.alert_owner_id
        ).correlate(Alert).scalar_subquery()

    return Alert.alert_source_event_time


# What `CaseAssetsSchema` and `IocSchema` read off an asset or an IOC
# besides its own columns, as nested in `AlertSchema`.
_ASSET_DISPLAY_RELATIONSHIPS = (
    CaseAssets.asset_type,
    CaseAssets.analysis_status,
    CaseAssets.iocs,
    CaseAssets.flags
)
_IOC_DISPLAY_RELATIONSHIPS = (
    Ioc.ioc_type,
    Ioc.tlp
)


def _alert_list_options(include_observables: bool = True):
    """Eager loads shared by every alert-list response. Without these the
    marshalling step fires one query per alert per relationship.

    This has to cover everything `AlertSchema` reads, nested schemas
    included — `include_relationships` makes it dump `comments` and
    `clusters`, and each asset and IOC brings its own relationships. A
    relationship left out here costs a query per row of the page, which
    on a full queue is over a thousand round-trips.

    `include_observables=False` leaves the assets and IOCs out, for the
    callers that do not dump them (see `get_alerts_observables_summary`).
    """
    options = [
        selectinload(Alert.severity),
        selectinload(Alert.status),
        selectinload(Alert.customer),
        selectinload(Alert.classification),
        selectinload(Alert.owner),
        selectinload(Alert.resolution_status),
        selectinload(Alert.investigation_flow),
        selectinload(Alert.cases),
        selectinload(Alert.clusters),
        selectinload(Alert.comments)
    ]
    if include_observables:
        options.extend(selectinload(Alert.iocs).selectinload(attribute)
                       for attribute in _IOC_DISPLAY_RELATIONSHIPS)
        options.extend(selectinload(Alert.assets).selectinload(attribute)
                       for attribute in _ASSET_DISPLAY_RELATIONSHIPS)
    return tuple(options)


# How many assets and IOCs of each alert a summary listing carries.
ALERT_OBSERVABLES_PREVIEW_LIMIT = 10


def _first_observables(association, observable_column, alert_ids, limit):
    """`{alert_id: ([observable ids], total)}`, the first `limit` ids by
    value. One query, served by the association's primary key."""
    ranked = select(
        association.c.alert_id,
        observable_column,
        func.row_number().over(
            partition_by=association.c.alert_id, order_by=observable_column
        ).label('rank'),
        func.count().over(partition_by=association.c.alert_id).label('total')
    ).where(association.c.alert_id.in_(alert_ids)).subquery()

    rows = db.session.execute(
        select(ranked.c.alert_id, ranked.c[observable_column.name], ranked.c.total)
        .where(ranked.c.rank <= limit)
        .order_by(ranked.c.alert_id, ranked.c.rank)
    ).all()

    first = {}
    for alert_identifier, observable_identifier, total in rows:
        identifiers, _total = first.get(alert_identifier, ([], total))
        identifiers.append(observable_identifier)
        first[alert_identifier] = (identifiers, total)
    return first


def get_alerts_observables_summary(alert_ids: List[int],
                                   limit: int = ALERT_OBSERVABLES_PREVIEW_LIMIT) -> dict:
    """The first `limit` assets and IOCs of each alert, and how many it has.

    Returns `{alert_id: {'assets', 'assets_count', 'iocs', 'iocs_count'}}`,
    with an entry for every id in `alert_ids`. An alert can carry hundreds
    of assets; listing a queue page with all of them loaded and dumped
    weighs megabytes, when a row only shows a handful.

    The previews are plain lists, never assigned to `Alert.assets` or
    `Alert.iocs` — on a session object that would unlink the rest.
    """
    alert_ids = list(dict.fromkeys(alert_ids))
    summary = {alert_identifier: {'assets': [], 'assets_count': 0, 'iocs': [], 'iocs_count': 0}
               for alert_identifier in alert_ids}
    if not alert_ids:
        return summary

    first_assets = _first_observables(alert_assets_association, alert_assets_association.c.asset_id,
                                      alert_ids, limit)
    first_iocs = _first_observables(alert_iocs_association, alert_iocs_association.c.ioc_id,
                                    alert_ids, limit)

    asset_ids = {i for identifiers, _total in first_assets.values() for i in identifiers}
    ioc_ids = {i for identifiers, _total in first_iocs.values() for i in identifiers}

    assets_by_id = {}
    if asset_ids:
        assets_by_id = {
            asset.asset_id: asset
            for asset in db.session.query(CaseAssets).options(
                *(selectinload(attribute) for attribute in _ASSET_DISPLAY_RELATIONSHIPS)
            ).filter(CaseAssets.asset_id.in_(asset_ids)).all()
        }

    iocs_by_id = {}
    if ioc_ids:
        iocs_by_id = {
            ioc.ioc_id: ioc
            for ioc in db.session.query(Ioc).options(
                *(selectinload(attribute) for attribute in _IOC_DISPLAY_RELATIONSHIPS)
            ).filter(Ioc.ioc_id.in_(ioc_ids)).all()
        }

    for alert_identifier, (identifiers, total) in first_assets.items():
        summary[alert_identifier]['assets'] = [assets_by_id[i] for i in identifiers if i in assets_by_id]
        summary[alert_identifier]['assets_count'] = total
    for alert_identifier, (identifiers, total) in first_iocs.items():
        summary[alert_identifier]['iocs'] = [iocs_by_id[i] for i in identifiers if i in iocs_by_id]
        summary[alert_identifier]['iocs_count'] = total

    return summary


def get_filtered_alerts(
        start_date: str,
        end_date: str,
        source_start_date: str,
        source_end_date: str,
        title: str,
        description: str,
        status: int,
        severity: int,
        owner: int,
        source: str,
        tags: str,
        case_id: int,
        client: int,
        classification: int,
        alert_ids: List[int],
        assets: List[str],
        iocs: List[str],
        resolution_status: List[int],
        page: int,
        per_page: int,
        sort: str,
        user_identifier: int | None,
        source_reference,
        custom_conditions: List[dict],
        cluster_id: int | None = None,
        order_by: str | None = None,
        query: str | None = None,
        query_user_identifier: int | None = None,
        include_observables: bool = True,
    ) -> Pagination:
    conditions = _alert_filter_conditions(
        start_date, end_date, source_start_date, source_end_date, title, description,
        status, severity, owner, source, tags, case_id, client, classification,
        alert_ids, assets, iocs, resolution_status, user_identifier, source_reference,
        cluster_id, query, query_user_identifier
    )

    query = db.session.query(Alert).options(*_alert_list_options(include_observables))

    applied = _apply_alert_custom_conditions(query, conditions, custom_conditions)
    if applied is None:
        return None
    query, conditions = applied

    # Combine conditions
    combined_conditions = combine_conditions(conditions, 'and')

    order_func = desc if sort == "desc" else asc

    try:
        # Query the alerts using the filter conditions

        if combined_conditions is not None:
            query = query.filter(combined_conditions)

        # `alert_id` is only a tiebreaker, but sorting on a low-cardinality
        # column (status, severity) leaves plenty of ties, and without it
        # Postgres is free to reorder them between pages — which lets the
        # same alert show up twice, or not at all, while paging.
        filtered_alerts = query.order_by(
            order_func(_alert_sort_expression(order_by)),
            order_func(Alert.alert_id)
        ).paginate(page=page, per_page=per_page, error_out=False)

        return filtered_alerts

    except Exception as e:
        logger.exception(f"Error getting alerts: {str(e)}")
        return None


# A grouped queue row carries its matching member alerts inline so the UI
# can expand a cluster without a second round-trip. Clusters are unbounded
# in principle, so cap what we hydrate and report the true match count
# alongside; the queue links out to the cluster page past the cap.
ALERT_GROUP_MEMBER_LIMIT = 50


def group_alert_units(unit_rows, member_pairs, member_limit=ALERT_GROUP_MEMBER_LIMIT):
    """Turn the two raw result sets of the grouped query into ordered units.

    `unit_rows` is the paginated `(kind, unit_id)` sequence — one entry per
    queue slot, already in display order. `member_pairs` is every
    `(cluster_id, alert_id)` membership among the *matching* alerts, in
    display order too.

    Returns `(units, alert_ids_to_hydrate)` where each unit is a dict
    describing one queue row. Pure: no session access, so the ordering and
    capping rules are unit-testable.
    """
    members: dict = {}
    for cluster_identifier, alert_identifier in member_pairs:
        members.setdefault(cluster_identifier, []).append(alert_identifier)

    units = []
    wanted = []
    for kind, unit_id in unit_rows:
        if kind == 'cluster':
            matched = members.get(unit_id, [])
            shown = matched[:member_limit]
            wanted.extend(shown)
            units.append({
                'kind': 'cluster',
                'cluster_id': unit_id,
                'alert_ids': shown,
                'alerts_total': len(matched),
                'alerts_truncated': len(matched) > len(shown)
            })
        else:
            wanted.append(unit_id)
            units.append({'kind': 'alert', 'alert_id': unit_id})

    # Preserve first-seen order while dropping the duplicates an alert in
    # several clusters produces — it is rendered under each of them, but
    # only needs loading once.
    seen = set()
    unique = []
    for alert_identifier in wanted:
        if alert_identifier not in seen:
            seen.add(alert_identifier)
            unique.append(alert_identifier)

    return units, unique


def page_alert_group_units(session, matches, association, ascending, page, per_page):
    """One page of queue units for `matches`, without sorting all of them.

    `matches` is a subquery of `(alert_id, sort_value)` and `association` the
    alert↔cluster link. Returns `(unit_rows, total_units, total_alerts)`,
    `unit_rows` being `(kind, unit_id)` pairs in display order.

    Clustered and orphan units are ranked separately, each cut down to the
    `page * per_page` rows that could possibly reach this page, and only
    those few rows are merged and sorted. Sorting the union of every unit
    instead read the whole alerts table and sorted it, once per count and
    once for the page, however few clusters there were — the orphan half is
    what lets Postgres walk the sort column's index and stop early.

    The unit total is likewise derived (clusters + matches - clustered
    matches) rather than counted over that union.
    """
    order_func = asc if ascending else desc
    # Which end of a cluster represents it: the page reads from the
    # leading edge, so ascending order wants the smallest member value
    # and descending the largest.
    cluster_value = func.min if ascending else func.max
    window = page * per_page

    cluster_units = session.query(
        association.cluster_id.label('unit_id'),
        cluster_value(matches.c.sort_value).label('sort_value')
    ).join(
        matches, matches.c.alert_id == association.alert_id
    ).group_by(association.cluster_id)

    top_clusters = cluster_units.order_by(
        order_func(cluster_value(matches.c.sort_value)), order_func(association.cluster_id)
    ).limit(window).subquery()

    top_orphans = session.query(
        matches.c.alert_id.label('unit_id'),
        matches.c.sort_value.label('sort_value')
    ).filter(
        ~exists().where(association.alert_id == matches.c.alert_id)
    ).order_by(
        order_func(matches.c.sort_value), order_func(matches.c.alert_id)
    ).limit(window).subquery()

    units = union_all(
        select(literal('cluster').label('kind'), top_clusters.c.unit_id, top_clusters.c.sort_value),
        select(literal('alert').label('kind'), top_orphans.c.unit_id, top_orphans.c.sort_value)
    ).subquery()

    # `unit_id` is only a tiebreaker; without it Postgres is free to
    # reorder units sharing a sort value between pages, which would let
    # the same row appear twice or not at all while paging.
    rows = session.query(
        units.c.kind, units.c.unit_id
    ).order_by(
        order_func(units.c.sort_value), order_func(units.c.unit_id)
    ).limit(per_page).offset((page - 1) * per_page).all()

    # Units drive pagination, but callers still want to say "N alerts
    # match" in a heading — a number the unit count can't give them.
    total_alerts = session.query(func.count()).select_from(matches).scalar() or 0
    cluster_count = session.query(func.count()).select_from(cluster_units.subquery()).scalar() or 0
    clustered_matches = session.query(func.count()).select_from(matches).filter(
        matches.c.alert_id.in_(select(association.alert_id))
    ).scalar() or 0

    total_units = cluster_count + total_alerts - clustered_matches

    return [(kind, unit_id) for kind, unit_id in rows], total_units, total_alerts


def get_filtered_alert_groups(
        start_date: str,
        end_date: str,
        source_start_date: str,
        source_end_date: str,
        title: str,
        description: str,
        status: int,
        severity: int,
        owner: int,
        source: str,
        tags: str,
        case_id: int,
        client: int,
        classification: int,
        alert_ids: List[int],
        assets: List[str],
        iocs: List[str],
        resolution_status: List[int],
        page: int,
        per_page: int,
        sort: str,
        user_identifier: int | None,
        source_reference,
        custom_conditions: List[dict],
        cluster_id: int | None = None,
        order_by: str | None = None,
        query: str | None = None,
        query_user_identifier: int | None = None,
        include_observables: bool = True,
    ) -> Optional[dict]:
    """List alerts as *queue units* instead of as a flat page of alerts.

    A unit is either an alert cluster that holds at least one matching
    alert, or a matching alert that belongs to no cluster at all. So a
    clustered alert is never listed at top level — it is only reachable
    inside its cluster — and an alert that belongs to several clusters is
    listed under each of them.

    Pagination counts units, which is the whole point: a cluster of forty
    alerts takes one slot rather than swamping the page. A cluster takes
    the leading value of `order_by` among its matching members — the
    newest event time when sorting newest-first, the oldest when sorting
    oldest-first — so it lands where the member you were looking for
    would have been.

    Returns None on the same filtering errors `get_filtered_alerts` does.
    `include_observables=False` leaves the alerts' assets and IOCs unloaded,
    as `get_filtered_alerts` does.
    """
    conditions = _alert_filter_conditions(
        start_date, end_date, source_start_date, source_end_date, title, description,
        status, severity, owner, source, tags, case_id, client, classification,
        alert_ids, assets, iocs, resolution_status, user_identifier, source_reference,
        cluster_id, query, query_user_identifier
    )

    matching = db.session.query(
        Alert.alert_id.label('alert_id'),
        _alert_sort_expression(order_by).label('sort_value')
    )

    applied = _apply_alert_custom_conditions(matching, conditions, custom_conditions)
    if applied is None:
        return None
    matching, conditions = applied

    combined_conditions = combine_conditions(conditions, 'and')
    if combined_conditions is not None:
        matching = matching.filter(combined_conditions)

    ascending = sort != 'desc'
    order_func = asc if ascending else desc
    page = max(page or 1, 1)
    per_page = max(per_page or 1, 1)

    try:
        matches = matching.subquery()
        association = AlertClusterAssociation

        rows, total, total_alerts = page_alert_group_units(
            db.session, matches, association, ascending, page, per_page
        )

        cluster_ids = [unit_id for kind, unit_id in rows if kind == 'cluster']

        member_pairs = []
        if cluster_ids:
            member_pairs = db.session.query(
                association.cluster_id, matches.c.alert_id
            ).join(
                matches, matches.c.alert_id == association.alert_id
            ).filter(
                association.cluster_id.in_(cluster_ids)
            ).order_by(
                order_func(matches.c.sort_value), order_func(matches.c.alert_id)
            ).all()

        units_out, hydrate_ids = group_alert_units(rows, member_pairs)

        alerts_by_id = {}
        if hydrate_ids:
            alerts_by_id = {
                alert.alert_id: alert
                for alert in db.session.query(Alert).options(
                    *_alert_list_options(include_observables)
                ).filter(Alert.alert_id.in_(hydrate_ids)).all()
            }

        clusters_by_id = {}
        if cluster_ids:
            clusters_by_id = {
                cluster.cluster_id: cluster
                for cluster in db.session.query(AlertCluster).options(
                    selectinload(AlertCluster.status),
                    selectinload(AlertCluster.severity),
                    selectinload(AlertCluster.customer),
                    selectinload(AlertCluster.owner),
                    selectinload(AlertCluster.case),
                    selectinload(AlertCluster.source_rule),
                    selectinload(AlertCluster.investigation_flow),
                    # `AlertClusterSchema.alert_ids` walks this relationship;
                    # eager-loading turns a query-per-cluster into one query.
                    # Only the ids are read, and a cluster can hold
                    # thousands of alerts, so their payload columns stay
                    # behind.
                    selectinload(AlertCluster.alerts).load_only(Alert.alert_id)
                ).filter(AlertCluster.cluster_id.in_(cluster_ids)).all()
            }

        items = []
        for unit in units_out:
            if unit['kind'] == 'cluster':
                cluster = clusters_by_id.get(unit['cluster_id'])
                if cluster is None:
                    # Deleted between the two queries; drop rather than
                    # emit a row the UI cannot render.
                    continue
                items.append({
                    'kind': 'cluster',
                    'cluster': cluster,
                    'alerts': [alerts_by_id[i] for i in unit['alert_ids'] if i in alerts_by_id],
                    'alerts_total': unit['alerts_total'],
                    'alerts_truncated': unit['alerts_truncated']
                })
            else:
                alert = alerts_by_id.get(unit['alert_id'])
                if alert is not None:
                    items.append({'kind': 'alert', 'alert': alert})

        pages = -(-total // per_page)

        return {
            'items': items,
            'total': total,
            'total_alerts': total_alerts,
            'page': page,
            'per_page': per_page,
            'pages': pages,
            'next_page': page + 1 if page < pages else None
        }

    except Exception as e:
        logger.exception(f"Error grouping alerts by cluster: {str(e)}")
        return None


def add_alert(
        title,
        description,
        source,
        status,
        severity,
        owner
):
    """
    Add an alert to the database

    args:
        title (str): The title of the alert
        description (str): The description of the alert
        source (str): The source of the alert
        status (str): The status of the alert
        severity (str): The severity of the alert
        owner (str): The owner of the alert

    returns:
        Alert: The alert that was added to the database
    """
    # Create the alert
    alert = Alert()
    alert.alert_title = title
    alert.alert_description = description
    alert.alert_source = source
    alert.alert_status = status
    alert.alert_severity = severity
    alert.alert_owner_id = owner

    # Add the alert to the database
    db_create(alert)

    return alert


def get_alert_by_id(alert_id: int) -> Optional[Alert]:
    """
    Get an alert from the database

    args:
        alert_id (int): The ID of the alert

    returns:
        Alert: The alert that was retrieved from the database
    """
    return (
        db.session.query(Alert)
        .options(selectinload(Alert.iocs), selectinload(Alert.assets))
        .filter(Alert.alert_id == alert_id)
        .first()
    )


def get_alert_for_display(alert_id: int) -> Optional[Alert]:
    """The alert `alert_id` with everything `AlertSchema` dumps loaded.

    `get_alert_by_id` stops at the alert's own IOCs and assets, which is
    all most callers need; dumping the alert from there reads each asset's
    IOC links one query at a time, so an alert carrying 500 assets costs
    500 round-trips to display. Also usable on an alert already in the
    session — whatever is not loaded yet, or was expired by a commit, is
    loaded in batches.
    """
    return (
        db.session.query(Alert)
        .options(*_alert_list_options())
        .filter(Alert.alert_id == alert_id)
        .first()
    )


def get_unspecified_event_category():
    """
    Get the id of the 'Unspecified' event category
    """
    event_cat = EventCategory.query.filter(
        EventCategory.name == 'Unspecified'
    ).first()

    return event_cat


def _parse_case_tags(case_tags: Optional[str]) -> List[str]:
    """Split an escalation's comma-separated tag string into tag titles.

    `case_tags` is optional on every escalate/merge route and reaches us
    straight from the request body, so None and '' are both normal inputs
    and must yield no tags rather than raise.

    Empty parts are dropped and titles deduplicated because both end up as
    an IntegrityError downstream: `tags.tag_title` is unique (an empty
    title would be interned once and then haunt tag autocomplete) and
    `case_tags` is unique on (case_id, tag_id), so appending the same
    get-or-create row twice fails the constraint.

    :param case_tags: Comma-separated tag titles, or None
    :return: The list of tag titles to attach, in the order given
    """
    if not case_tags:
        return []

    titles = []
    for part in case_tags.split(','):
        title = part.strip()
        if title and title not in titles:
            titles.append(title)

    return titles


def _new_case_tag_titles(case: Cases, case_tags: Optional[str]) -> List[str]:
    """Titles from `case_tags` that the case is not already carrying.

    `_parse_case_tags` dedupes within the incoming string, but it cannot
    see what the case already has. Escalating into an existing case can
    re-apply a tag that is already on it, and since `Tags.save()` is
    get-or-create it hands back the very row the case holds — appending
    that a second time breaks `case_tags`'s unique (case_id, tag_id).

    That is ordinary input, not an edge case: merging into an open case
    is the common escalation and analysts reuse a small tag vocabulary,
    so the second alert tagged `phishing` would otherwise fail.

    Compared by title because that is what `Tags.save()` keys on, which
    also avoids a lookup for tags the case already holds.

    :param case: The case the tags would be attached to
    :param case_tags: Comma-separated tag titles, or None
    :return: The titles to attach, in the order given
    """
    existing_titles = {tag.tag_title for tag in case.tags}

    return [title for title in _parse_case_tags(case_tags) if title not in existing_titles]


def create_case_from_alerts(alerts: List[Alert], iocs_list: Optional[List[str]], assets_list: Optional[List[str]], case_title: str,
                            note: str, import_as_event: bool, case_tags: str, template_id: int) -> Cases:
    """
    Create a case from multiple alerts

    args:
        alerts (Alert): The Alerts
        iocs_list (list): The UUIDs of the alert IOCs to import; None imports none
        assets_list (list): The UUIDs of the alert assets to import; None imports none
        note (str): The note to add to the case
        import_as_event (bool): Whether to import the alert as an event
        case_tags (str): The tags to add to the case
        case_title (str): The title of the case
        template_id (int): The ID of the template to use

    returns:
        Cases: The case that was created from the alert
    """

    escalation_note = ""
    if note:
        escalation_note = f"\n\n### Escalation note\n\n{note}\n\n"

    # Default to empty prefix — the variable is unconditionally
    # referenced when building the case name below, and passing
    # `template_id=None` (the incident-escalation path does) would
    # otherwise raise UnboundLocalError.
    case_template_title_prefix = ""
    if template_id is not None and template_id != 0 and template_id != '':
        case_template = get_case_template_by_id(template_id)
        if case_template:
            case_template_title_prefix = case_template.title_prefix

    # One mention chip per escalated alert, space-separated so they wrap
    # as a row of chips in the editor. See `create_case_from_alert` for
    # the single-alert equivalent.
    alerts_chips = ' '.join(
        build_mention_span('alert', alert.alert_id, f'Alert #{alert.alert_id}')
        for alert in alerts
    )

    # Create the case
    case = Cases(
        name=f"[ALERT]{case_template_title_prefix} "
             f"Merge of alerts {', '.join([str(alert.alert_id) for alert in alerts])}" if not case_title else
             f"{case_template_title_prefix} {case_title}",
        description=f"*Alerts escalated by {iris_current_user.name}*\n\n{escalation_note}"
                    f"### IRIS alert links\n\n{alerts_chips}",
        soc_id='',
        client_id=alerts[0].alert_customer_id,
        user=iris_current_user,
        classification_id=alerts[0].alert_classification_id,
        state_id=get_case_state_by_name('Open').state_id
    )

    case_db_save(case)

    for tag_title in _parse_case_tags(case_tags):
        tag = Tags(tag_title=tag_title)
        tag = tag.save()
        case.tags.append(tag)

    db.session.commit()

    # Alerts escalated together often carry the same indicators. Each
    # distinct IOC (type, value) and asset (type, name) becomes a single
    # case row, the first alert's; later alerts link to that row instead
    # of adding a copy. Same keys as `merge_alert_in_case`.
    case_ioc_ids = {}
    case_asset_ids = {}
    asset_ioc_links = {}

    # Link the alert to the case
    for alert in alerts:
        alert.cases.append(case)

        ioc_links = []
        asset_links = []

        # Add the IOCs to the case
        for ioc_uuid in iocs_list or []:
            for alert_ioc in alert.iocs:
                if str(alert_ioc.ioc_uuid) == ioc_uuid:
                    ioc_key = (alert_ioc.ioc_type_id, alert_ioc.ioc_value)
                    if ioc_key not in case_ioc_ids:
                        if alert_ioc.case_id is not None:
                            # Already in another case: import a copy rather
                            # than move it out, as `create_case_from_alert` does
                            new_alert_ioc = deepcopy(alert_ioc)
                            make_transient(new_alert_ioc)

                            new_alert_ioc.ioc_id = None
                            new_alert_ioc.ioc_uuid = ioc_uuid
                            new_alert_ioc.user_id = iris_current_user.id
                            new_alert_ioc.case_id = case.case_id

                            db_create(new_alert_ioc)

                            alert_ioc = new_alert_ioc

                        add_ioc(alert_ioc, iris_current_user.id, case.case_id)
                        case_ioc_ids[ioc_key] = alert_ioc.ioc_id

                    if case_ioc_ids[ioc_key] not in ioc_links:
                        ioc_links.append(case_ioc_ids[ioc_key])

        # Add the assets to the case
        for asset_uuid in assets_list or []:
            for alert_asset in alert.assets:
                if str(alert_asset.asset_uuid) == asset_uuid:
                    asset_key = (alert_asset.asset_type_id, alert_asset.asset_name)
                    if asset_key not in case_asset_ids:
                        if alert_asset.case_id is not None:
                            # Already in another case: import a copy rather
                            # than move it out, as `create_case_from_alert` does
                            new_alert_asset = deepcopy(alert_asset)
                            make_transient(new_alert_asset)

                            new_alert_asset.asset_id = None
                            new_alert_asset.asset_uuid = asset_uuid

                            db_create(new_alert_asset)

                            alert_asset = new_alert_asset

                        # After the copy, so the other case keeps its status
                        alert_asset.analysis_status_id = get_unspecified_analysis_status_id()

                        asset = create_asset(asset=alert_asset,
                                             caseid=case.case_id,
                                             user_id=iris_current_user.id
                                             )
                        asset.asset_uuid = alert_asset.asset_uuid
                        case_asset_ids[asset_key] = asset.asset_id

                    asset_id = case_asset_ids[asset_key]

                    # `set_ioc_links` replaces the asset's links, so keep
                    # those of the earlier alerts that share the asset.
                    asset_ioc_links.setdefault(asset_id, set()).update(ioc_links)
                    set_ioc_links(list(asset_ioc_links[asset_id]), asset_id)

                    if asset_id not in asset_links:
                        asset_links.append(asset_id)

        # Add event to timeline
        if import_as_event:
            unspecified_cat = get_unspecified_event_category()

            event_schema = EventSchema()
            event = event_schema.load({
                'event_title': f"[ALERT] {alert.alert_title}",
                'event_content': alert.alert_description,
                'event_source': alert.alert_source,
                'event_raw': json.dumps(alert.alert_source_content, indent=4),
                'event_date': alert.alert_source_event_time.strftime("%Y-%m-%dT%H:%M:%S.%f"),
                'event_date_wtz': alert.alert_source_event_time.strftime("%Y-%m-%dT%H:%M:%S.%f"),
                'event_iocs': ioc_links,
                'event_assets': asset_links,
                'event_tags': alert.alert_tags,
                'event_tz': '+00:00',
                'event_category_id': unspecified_cat.id,
            }, session=db.session)

            event.case_id = case.case_id
            event.user_id = iris_current_user.id
            event.event_added = datetime.utcnow()

            add_obj_history_entry(event, 'created')

            db.session.add(event)
            update_timeline_state(case.case_id)

            event.category = [unspecified_cat]

            update_event_assets(event.event_id, case.case_id, asset_links, ioc_links, False)

            update_event_iocs(event.event_id, case.case_id, ioc_links)

    if template_id is not None and template_id != 0 and template_id != '':
        case, _ = case_template_post_modifier(case, template_id)

    db.session.commit()

    return case


def create_case_from_alert(alert: Alert, iocs_list: Optional[List[str]], assets_list: Optional[List[str]], case_title: str,
                           note: str, import_as_event: bool, case_tags: str, template_id: int) -> Cases:
    """
    Create a case from an alert

    args:
        alert (Alert): The Alert
        iocs_list (list): The UUIDs of the alert IOCs to import; None imports none
        assets_list (list): The UUIDs of the alert assets to import; None imports none
        note (str): The note to add to the case
        import_as_event (bool): Whether to import the alert as an event
        case_tags (str): The tags to add to the case
        case_title (str): The title of the case
        template_id (int): The template to use for the case

    returns:
        Cases: The case that was created from the alert
    """

    escalation_note = ""
    if note:
        escalation_note = f"\n\n### Escalation note\n\n{note}\n\n"

    case_template_title_prefix = ""

    if template_id is not None and template_id != 0 and template_id != '':
        case_template = get_case_template_by_id(template_id)
        if case_template:
            case_template_title_prefix = case_template.title_prefix

    # A real mention chip, not the v2 FontAwesome link: the case summary
    # is a collaborative document whose parser runs with `html: False`,
    # so anything that isn't a chip the renderer knows shows up as
    # literal markup in the editor.
    alert_chip = build_mention_span('alert', alert.alert_id, f'Alert #{alert.alert_id}')

    # Create the case
    case = Cases(
        name=f"[ALERT]{case_template_title_prefix} {alert.alert_title}" if not case_title else f"{case_template_title_prefix} {case_title}",
        description=f"*Alert escalated by {iris_current_user.name}*\n\n{escalation_note}"
                    f"### Alert description\n\n{alert.alert_description}"
                    f"\n\n### IRIS alert link\n\n{alert_chip}",
        soc_id=alert.alert_id,
        client_id=alert.alert_customer_id,
        user=iris_current_user,
        classification_id=alert.alert_classification_id,
        state_id=get_case_state_by_name('Open').state_id
    )

    case_db_save(case)

    for tag_title in _parse_case_tags(case_tags):
        tag = Tags(tag_title=tag_title)
        tag = tag.save()
        case.tags.append(tag)

    case.severity_id = alert.alert_severity_id

    db.session.commit()

    # Link the alert to the case
    alert.cases.append(case)

    ioc_links = []
    asset_links = []

    # Add the IOCs to the case
    for ioc_uuid in iocs_list or []:
        for alert_ioc in alert.iocs:
            if str(alert_ioc.ioc_uuid) == ioc_uuid:

                # Make sure we don't have an existing IOC already
                tmp_ioc = Ioc.query.filter(
                    Ioc.case_id == case.case_id,
                    Ioc.ioc_value == alert_ioc.ioc_value,
                    Ioc.ioc_type_id == alert_ioc.ioc_type_id
                ).first()

                if tmp_ioc:
                    # Skip as we already have it in the case
                    ioc_links.append(tmp_ioc.ioc_id)
                    continue

                if alert_ioc.case_id is not None:
                    # Make a deep copy of the ioc
                    # prevent the ioc to conflict with the existing ioc
                    new_alert_ioc = deepcopy(alert_ioc)
                    make_transient(new_alert_ioc)

                    new_alert_ioc.ioc_id = None
                    new_alert_ioc.ioc_uuid = ioc_uuid
                    new_alert_ioc.user_id = iris_current_user.id
                    new_alert_ioc.case_id = case.case_id

                    db_create(new_alert_ioc)

                    alert_ioc = new_alert_ioc

                add_ioc(alert_ioc, iris_current_user.id, case.case_id)
                ioc_links.append(alert_ioc.ioc_id)

    # Add the assets to the case
    for asset_uuid in assets_list or []:
        for alert_asset in alert.assets:
            if str(alert_asset.asset_uuid) == asset_uuid:
                alert_asset.analysis_status_id = get_unspecified_analysis_status_id()

                if alert_asset.case_id is not None:
                    # Make a deep copy of the asset
                    # prevent the asset to conflict with the existing asset
                    new_alert_asset = deepcopy(alert_asset)
                    make_transient(new_alert_asset)

                    new_alert_asset.asset_id = None
                    new_alert_asset.asset_uuid = asset_uuid

                    db_create(new_alert_asset)

                    alert_asset = new_alert_asset

                asset = create_asset(asset=alert_asset,
                                     caseid=case.case_id,
                                     user_id=iris_current_user.id
                                     )
                asset.asset_uuid = alert_asset.asset_uuid

                set_ioc_links(ioc_links, asset.asset_id)
                asset_links.append(asset.asset_id)

    # Add event to timeline
    if import_as_event:
        unspecified_cat = get_unspecified_event_category()

        event_schema = EventSchema()
        event = event_schema.load({
            'event_title': f"[ALERT] {alert.alert_title}",
            'event_content': alert.alert_description if alert.alert_description else "",
            'event_source': alert.alert_source if alert.alert_source else "",
            'event_raw': json.dumps(alert.alert_source_content, indent=4) if alert.alert_source_content else "",
            'event_date': alert.alert_source_event_time.strftime("%Y-%m-%dT%H:%M:%S.%f") if alert.alert_source_event_time else datetime.now().strftime("%Y-%m-%dT%H:%M:%S.%f"),
            'event_date_wtz': alert.alert_source_event_time.strftime("%Y-%m-%dT%H:%M:%S.%f") if alert.alert_source_event_time else datetime.now().strftime("%Y-%m-%dT%H:%M:%S.%f"),
            'event_iocs': ioc_links,
            'event_assets': asset_links,
            'event_tags': alert.alert_tags + ',alert' if alert.alert_tags else "alert",
            'event_tz': '+00:00',
            'event_category_id': unspecified_cat.id,
            'event_in_graph': True,
            'event_in_summary': True
        }, session=db.session)

        event.case_id = case.case_id
        event.user_id = iris_current_user.id
        event.event_added = datetime.utcnow()

        add_obj_history_entry(event, 'created')

        db.session.add(event)
        update_timeline_state(case.case_id)

        event.category = [unspecified_cat]

        update_event_assets(event.event_id, case.case_id, asset_links, ioc_links, False)

        update_event_iocs(event.event_id, case.case_id, ioc_links)

    if template_id is not None and template_id != 0 and template_id != '':
        case, _ = case_template_post_modifier(case, template_id)

    db.session.commit()

    return case


def merge_alert_in_case(alert: Alert, case: Cases, iocs_list: Optional[List[str]],
                        assets_list: Optional[List[str]], note: str, import_as_event: bool, case_tags: str):
    """
    Merge an alert in a case

    args:
        alert (Alert): The Alert
        case (Cases): The Case
        iocs_list (list): The UUIDs of the alert IOCs to import; None imports none
        case_title (str): The title of the case
        assets_list (list): The UUIDs of the alert assets to import; None imports none
        note (str): The note to add to the case
        import_as_event (bool): Whether to import the alert as an event
        case_tags (str): The tags to add to the case
    """
    if case in alert.cases:
        return case

    escalation_note = ""
    if note:
        escalation_note = f"\n\n### Escalation note\n\n{note}\n\n"

    # The chip sits OUTSIDE the italics on purpose: a mention is an atomic
    # node, and the collab renderer can only carry marks on text, so a chip
    # inside `*…*` would split the emphasis on the first flush.
    alert_chip = build_mention_span('alert', alert.alert_id, f'Alert #{alert.alert_id}')
    # Built ONCE and reused for both writes below (column + Y.Doc) so the
    # two representations of the summary cannot drift apart.
    summary_append = f"\n\n{alert_chip} *escalated by {iris_current_user.name}*\n\n{escalation_note}"
    case.description += summary_append

    # The case already exists here, so unlike the create paths it may
    # already carry some of these tags.
    for tag_title in _new_case_tag_titles(case, case_tags):
        tag = Tags(tag_title=tag_title).save()
        case.tags.append(tag)

    # Link the alert to the case
    alert.cases.append(case)

    ioc_links = []
    asset_links = []

    # Add the IOCs to the case
    for ioc_uuid in iocs_list or []:
        for alert_ioc in alert.iocs:
            if str(alert_ioc.ioc_uuid) == ioc_uuid:

                tmp_ioc = Ioc.query.filter(
                    Ioc.case_id == case.case_id,
                    Ioc.ioc_value == alert_ioc.ioc_value,
                    Ioc.ioc_type_id == alert_ioc.ioc_type_id
                ).first()

                if tmp_ioc:
                    alert_ioc = tmp_ioc

                add_ioc(alert_ioc, iris_current_user.id, case.case_id)
                ioc_links.append(alert_ioc.ioc_id)

    # Add the assets to the case
    for asset_uuid in assets_list or []:
        for alert_asset in alert.assets:
            # Filter selected assets by the user
            if str(alert_asset.asset_uuid) == asset_uuid:

                alert_asset.analysis_status_id = get_unspecified_analysis_status_id()

                # Check if the asset exists already in the case
                tmp_asset = CaseAssets.query.filter(and_(
                    CaseAssets.asset_name == alert_asset.asset_name,
                    CaseAssets.asset_type_id == alert_asset.asset_type_id,
                    CaseAssets.case_id == case.case_id
                )).first()

                if tmp_asset:
                    asset = tmp_asset
                else:
                    asset = create_asset(asset=alert_asset,
                                         caseid=case.case_id,
                                         user_id=iris_current_user.id
                                         )

                    set_ioc_links(ioc_links, asset.asset_id)

                asset_links.append(asset.asset_id)

    # Add event to timeline
    if import_as_event:
        unspecified_cat = get_unspecified_event_category()

        event_schema = EventSchema()
        event = event_schema.load({
            'event_title': f"[ALERT] {alert.alert_title}",
            'event_content': alert.alert_description,
            'event_source': alert.alert_source,
            'event_raw': json.dumps(alert.alert_source_content, indent=4),
            'event_date': alert.alert_source_event_time.strftime("%Y-%m-%dT%H:%M:%S.%f"),
            'event_date_wtz': alert.alert_source_event_time.strftime("%Y-%m-%dT%H:%M:%S.%f"),
            'event_iocs': ioc_links,
            'event_assets': asset_links,
            'event_tags': alert.alert_tags,
            'event_tz': '+00:00',
            'event_category_id': unspecified_cat.id,
            'event_in_graph': True,
            'event_in_summary': True
        }, session=db.session)

        event.case_id = case.case_id
        event.user_id = iris_current_user.id
        event.event_added = datetime.utcnow()

        add_obj_history_entry(event, 'created')

        db.session.add(event)
        update_timeline_state(case.case_id)

        event.category = [unspecified_cat]

        update_event_assets(event.event_id, case.case_id, asset_links, ioc_links, False)

        update_event_iocs(event.event_id, case.case_id, ioc_links)

    db.session.commit()

    # Mirror the summary append into the collaborative Y.Doc, if the case
    # summary has ever been opened. Without this the `case.description +=`
    # above is silently discarded: once a `collab_doc` row exists the Y.Doc
    # is authoritative (`ensure_snapshot` stops reading the column) and the
    # next `flush_to_source` renders the Y.Doc straight back over the
    # column, chip and all. `collab_append_markdown` is a no-op when no row
    # exists, which is why escalate-to-a-NEW-case keeps working unchanged.
    #
    # Deliberately AFTER the commit above: the helper commits the session
    # itself, so calling it earlier would flush a half-built merge.
    collab_append_markdown(f'case-summary:{case.case_id}', summary_append)


def unmerge_alert_from_case(alert: Alert, case: Cases):
    """
    Unmerge an alert from a case

    args:
        alert (Alert): The Alert
        case (Cases): The Case
    """
    # Check if the case is in the alert.cases list
    if case in alert.cases:
        # Unlink the alert from the case
        alert.cases.remove(case)
        db.session.commit()
    else:
        return False, f"Case {case.case_id} not linked with alert {alert.alert_id}"

    return True, f"Alert {alert.alert_id} unlinked from case {case.case_id}"


def get_alert_status_list():
    """
    Get a list of alert statuses

    returns:
        list: A list of alert statuses
    """
    return db.session.query(AlertStatus).distinct().all()


def get_alert_status_by_id(status_id: int) -> AlertStatus:
    """
    Get an alert status from the database

    args:
        status_id (int): The ID of the alert status

    returns:
        AlertStatus: The alert status that was retrieved from the database
    """
    return db.session.query(AlertStatus).filter(AlertStatus.status_id == status_id).first()


def search_alert_status_by_name(status_name: str, exact_match: False) -> AlertStatus:
    """
    Get an alert status from the database from its name

    args:
        status_name (str): The name of the alert status
        exact_match (bool): Whether to perform an exact match or not

    returns:
        AlertStatus: The alert status that was retrieved from the database
    """
    if exact_match:
        return db.session.query(AlertStatus).filter(func.lower(AlertStatus.status_name) == status_name.lower()).first()

    return db.session.query(AlertStatus).filter(AlertStatus.status_name.ilike(f"%{status_name}%")).all()


def get_alert_resolution_list():
    """
    Get a list of alert resolutions

    returns:
        list: A list of alert resolutions
    """
    return db.session.query(AlertResolutionStatus).distinct().all()


def get_alert_resolution_by_id(resolution_id: int) -> AlertResolutionStatus:
    """
    Get an alert resolution from the database

    args:
        resolution_id (int): The ID of the alert resolution

    returns:
        Alertresolution: The alert resolution that was retrieved from the database
    """
    return db.session.query(AlertResolutionStatus).filter(AlertResolutionStatus.resolution_status_id == resolution_id).first()


def search_alert_resolution_by_name(resolution_status_name: str, exact_match: False) -> AlertResolutionStatus:
    """
    Get an alert resolution from the database from its name

    args:
        resolution_name (str): The name of the alert resolution
        exact_match (bool): Whether to perform an exact match or not

    returns:
        Alertresolution: The alert resolution that was retrieved from the database
    """
    if exact_match:
        return db.session.query(AlertResolutionStatus).filter(func.lower(
            AlertResolutionStatus.resolution_status_name) == resolution_status_name.lower()).first()

    return db.session.query(AlertResolutionStatus).filter(
        AlertResolutionStatus.resolution_status_name.ilike(f"%{resolution_status_name}%")).all()


def cache_similar_alert(customer_id, assets: list[CaseAssets], iocs: list[Ioc], alert_id, creation_date):
    """
    Cache similar alerts

    args:
        customer_id (int): The ID of the customer
        assets (list): The list of assets
        iocs (list): The list of IOCs
        alert_id (int): The ID of the alert
        creation_date (datetime): The creation date of the alert

    returns:
        None

    """
    for asset in assets:
        cache_entry = SimilarAlertsCache(customer_id=customer_id, asset_name=asset.asset_name,
                                         asset_type_id=asset.asset_type_id, alert_id=alert_id,
                                         created_at=creation_date)
        db.session.add(cache_entry)

    for ioc in iocs:
        cache_entry = SimilarAlertsCache(customer_id=customer_id, ioc_value=ioc.ioc_value,
                                         ioc_type_id=ioc.ioc_type_id, alert_id=alert_id,
                                         created_at=creation_date)
        db.session.add(cache_entry)

    db.session.commit()


def register_related_alerts(new_alert=None, assets_list=None, iocs_list=None):
    """
    Register related alerts
    """

    # Step 1: Identify similar alerts based on title, assets, and IOCs
    similar_alerts = db.session.query(Alert).filter(
        Alert.alert_customer_id == new_alert.alert_customer_id,
        Alert.alert_id != new_alert.alert_id,
        or_(
            Alert.alert_title == new_alert.alert_title,
            Alert.assets.any(CaseAssets.asset_name.in_([asset.asset_name for asset in new_alert.assets])),
            Alert.iocs.any(Ioc.ioc_value.in_([ioc.ioc_value for ioc in new_alert.iocs]))
        )
    ).all()

    # Step 2: Create relationships in the AlertSimilarity table
    for similar_alert in similar_alerts:
        # Matching on title
        if new_alert.alert_title == similar_alert.alert_title:
            alert_similarity = AlertSimilarity(
                alert_id=new_alert.alert_id,
                similar_alert_id=similar_alert.alert_id,
                similarity_type="title_match"
            )
            db.session.add(alert_similarity)

        # Matching on assets
        for asset in new_alert.assets:
            if asset in similar_alert.assets:
                alert_similarity = AlertSimilarity(
                    alert_id=new_alert.alert_id,
                    similar_alert_id=similar_alert.alert_id,
                    similarity_type="asset_match",
                    matching_asset_id=asset.asset_id
                )
                db.session.add(alert_similarity)

        # Matching on IOCs
        for ioc in new_alert.iocs:
            if ioc in similar_alert.iocs:
                alert_similarity = AlertSimilarity(
                    alert_id=new_alert.alert_id,
                    similar_alert_id=similar_alert.alert_id,
                    similarity_type="ioc_match",
                    matching_ioc_id=ioc.ioc_id
                )
                db.session.add(alert_similarity)


def delete_similar_alert_cache(alert_id):
    """
    Delete the similar alert cache

    args:
        alert_id (int): The ID of the alert

    returns:
        None
    """
    SimilarAlertsCache.query.filter(SimilarAlertsCache.alert_id == alert_id).delete()
    db.session.commit()


def delete_related_alert_cache(alert_id):
    """
    Delete the related alerts cache

    args:
        alert_id (int): The ID of the alert

    returns:
        None
    """
    AlertSimilarity.query.filter(
        or_(
            AlertSimilarity.alert_id == alert_id,
            AlertSimilarity.similar_alert_id == alert_id
        )
    ).delete()
    db.session.commit()


def delete_similar_alerts_cache(alert_ids: List[int]):
    """
    Delete the similar alerts cache

    args:
        alert_ids (List(int)): The ID of the alert

    returns:
        None
    """
    SimilarAlertsCache.query.filter(SimilarAlertsCache.alert_id.in_(alert_ids)).delete()
    db.session.commit()


def delete_related_alerts_cache(alert_ids: List[int]):
    """
    Delete the related alerts cache

    args:
        alert_ids (List(int)): The ID of the alert

    returns:
        None
    """
    AlertSimilarity.query.filter(
        or_(
            AlertSimilarity.alert_id.in_(alert_ids),
            AlertSimilarity.similar_alert_id.in_(alert_ids)
        )
    ).delete()
    db.session.commit()


def get_related_alerts(customer_id, assets, iocs, details=False):
    """
    Check if an alert is related to another alert

    args:
        customer_id (int): The ID of the customer
        assets (list): The list of assets
        iocs (list): The list of IOCs
        details (bool): Whether to return the details of the related alerts

    returns:
        bool: True if the alert is related to another alert, False otherwise
    """
    asset_names = [asset.asset_name for asset in assets]
    ioc_values = [ioc.ioc_value for ioc in iocs]

    similar_assets = SimilarAlertsCache.query.filter(
        SimilarAlertsCache.customer_id == customer_id,
        SimilarAlertsCache.asset_name.in_(asset_names)
    ).all()

    similar_iocs = SimilarAlertsCache.query.filter(
        SimilarAlertsCache.customer_id == customer_id,
        SimilarAlertsCache.ioc_value.in_(ioc_values)
    ).all()

    similarities = {
        'assets': [asset.alert_id for asset in similar_assets],
        'iocs': [ioc.alert_id for ioc in similar_iocs]
    }

    return similarities


def get_related_alerts_details(customer_id, assets, iocs, open_alerts, closed_alerts, days_back, number_of_results):
    """
    Get the details of the related alerts

    args:
        customer_id (int): The ID of the customer
        assets (list): The list of assets
        iocs (list): The list of IOCs
        open_alerts (bool): Include open alerts
        closed_alerts (bool): Include closed alerts
        open_cases (bool): Include open cases
        closed_cases (bool): Include closed cases
        days_back (int): The number of days to look back
        number_of_results (int): The maximum number of alerts to return

    returns:
        dict: The details of the related alerts with matched assets and/or IOCs
    """
    asset_names = [(asset.asset_name, asset.asset_type_id) for asset in assets]
    ioc_values = [(ioc.ioc_value, ioc.ioc_type_id) for ioc in iocs]

    asset_type_alias = aliased(AssetsType)
    alert_status_filter = []

    if open_alerts:
        alert_status_filter += _get_open_alerts_status_identifiers()

    if closed_alerts:
        alert_status_filter += _get_closed_alerts_status_identifiers()

    conditions = and_(
        SimilarAlertsCache.customer_id == customer_id,
        and_(or_(
            tuple_(SimilarAlertsCache.asset_name, SimilarAlertsCache.asset_type_id).in_(asset_names),
            tuple_(SimilarAlertsCache.ioc_value, SimilarAlertsCache.ioc_type_id).in_(ioc_values)
        ),
        SimilarAlertsCache.created_at >= (func.now() - timedelta(days=days_back))
        )
    )

    if alert_status_filter:
        conditions = and_(conditions, Alert.alert_status_id.in_(alert_status_filter))

    related_alerts = db.session.query(
        Alert, SimilarAlertsCache.asset_name, SimilarAlertsCache.ioc_value, asset_type_alias.asset_icon_not_compromised
    ).join(
        SimilarAlertsCache, Alert.alert_id == SimilarAlertsCache.alert_id
    ).outerjoin(Alert.resolution_status).outerjoin(
        asset_type_alias, SimilarAlertsCache.asset_type_id == asset_type_alias.asset_id
    ).filter(conditions).limit(number_of_results).all()

    alerts_dict = {}

    for alert, asset_name, ioc_value, asset_icon_not_compromised in related_alerts:
        if alert.alert_id not in alerts_dict:
            alerts_dict[alert.alert_id] = {'alert': alert, 'assets': [], 'iocs': []}

        if any(name == asset_name for name, _ in asset_names):
            asset_info = {'asset_name': asset_name, 'icon': asset_icon_not_compromised}
            alerts_dict[alert.alert_id]['assets'].append(asset_info)

        if any(value == ioc_value for value, _ in ioc_values):
            alerts_dict[alert.alert_id]['iocs'].append(ioc_value)

    return alerts_dict


def get_assets_with_cases(added_assets, customer_id, open_cases, closed_cases):
    close_condition = _build_cases_closed_filter(open_cases, closed_cases)
    matching_asset_cases = (
        db.session.query(CaseAssets)
        .with_entities(CaseAssets.case_id, CaseAssets.asset_name, Cases.name, Cases.close_date, Cases.description)
        .join(CaseAssets.case)
        .filter(
            and_(
                CaseAssets.asset_name.in_(added_assets),
                close_condition,
                Cases.client_id == customer_id
            )
        )
        .distinct(CaseAssets.case_id)
        .all()
    )
    return matching_asset_cases


def get_iocs_with_cases(added_iocs, customer_id, open_cases, closed_cases):
    close_condition = _build_cases_closed_filter(open_cases, closed_cases)

    matching_ioc_cases = (
        db.session.query(Ioc)
        .with_entities(Ioc.case_id, Ioc.ioc_value, Cases.name, Cases.close_date, Cases.description)
        .join(Ioc.case)
        .filter(
            and_(
                Ioc.ioc_value.in_(added_iocs),
                close_condition,
                Cases.client_id == customer_id
            )
        )
        .distinct()
        .all()
    )
    return matching_ioc_cases


def _build_cases_closed_filter(open_cases, closed_cases):
    # OPEN
    if open_cases and not closed_cases:
        return Cases.close_date.is_(None)
    # CLOSED
    if closed_cases and not open_cases:
        return Cases.close_date.isnot(None)
    # ANY
    if open_cases and closed_cases:
        return Cases.close_date.isnot(None) | Cases.close_date.is_(None)
    return None


def _get_closed_alerts_status_identifiers():
    return _get_alerts_status_identifiers(['Closed', 'Merged', 'Escalated'])


def _get_open_alerts_status_identifiers():
    return _get_alerts_status_identifiers(['New', 'Assigned', 'In progress', 'Pending', 'Unspecified'])


def _get_alerts_status_identifiers(status_names):
    alert_status_ids = AlertStatus.query.with_entities(
        AlertStatus.status_id
    ).filter(AlertStatus.status_name.in_(status_names)).all()
    return [status_id for status_id, in alert_status_ids]


def get_alert_comments(alert_id: int) -> List[Comments]:
    """
    Get the comments of an alert

    args:
        alert_id (int): The ID of the alert

    returns:
        list: The list of comments
    """
    return Comments.query.filter(Comments.comment_alert_id == alert_id).all()


def get_alert_comment(alert_id: int, comment_id: int) -> Optional[Comments]:
    """
    Get a comment of an alert

    args:
        alert_id (int): The ID of the alert
        comment_id (int): The ID of the comment

    returns:
        Comments: The comment
    """
    return Comments.query.filter(
        Comments.comment_alert_id == alert_id,
        Comments.comment_id == comment_id
    ).first()


def delete_alert_comment(user_identifier, comment_id: int, alert_id: int) -> Tuple[bool, str]:
    """
    Delete a comment of an alert

    args:
        comment_id (int): The ID of the comment
    """
    comment = Comments.query.filter(
        Comments.comment_id == comment_id,
        Comments.comment_user_id == user_identifier,
        Comments.comment_alert_id == alert_id
    ).first()
    if not comment:
        return False, "You are not allowed to delete this comment"

    db_delete(comment)

    return True, "Comment deleted successfully"


def remove_alerts_from_assets_by_ids(alert_ids: List[int]) -> None:
    """
    Remove the alerts from the CaseAssets based on the alert_ids

    args:
        alert_ids (List[int]): list of alerts to remove

    returns:
        None
    """
    # Query the affected CaseAssets based on the alert_ids
    affected_case_assets = (
        db.session.query(CaseAssets)
        .join(alert_assets_association)
        .join(Alert, alert_assets_association.c.alert_id == Alert.alert_id)
        .filter(Alert.alert_id.in_(alert_ids))
        .all()
    )

    # Remove the alerts and delete the CaseAssets if not related to a case
    for case_asset in affected_case_assets:
        # Remove the alerts based on alert_ids
        case_asset.alerts = [alert for alert in case_asset.alerts if alert.alert_id not in alert_ids]

        # Delete the CaseAsset if it's not related to a case
        if case_asset.case_id is None:
            db.session.delete(case_asset)

    # Commit the changes
    db.session.commit()


def remove_alerts_from_iocs_by_ids(alert_ids: List[int]) -> None:
    """
    Remove the alerts from the Ioc based on the alert_ids

    args:
        alert_ids (List[int]): list of alerts to remove

    returns:
        None
    """
    # Query the affected CaseAssets based on the alert_ids
    affected_case_iocs = (
        db.session.query(Ioc)
        .join(alert_iocs_association)
        .join(Alert, alert_iocs_association.c.alert_id == Alert.alert_id)
        .filter(Alert.alert_id.in_(alert_ids))
        .all()
    )

    # Remove the alerts and delete the Ioc if not related to a case
    for ioc in affected_case_iocs:
        # Remove the alerts based on alert_ids
        ioc.alerts = [alert for alert in ioc.alerts if alert.alert_id not in alert_ids]

    # Commit the changes
    db.session.commit()


def remove_case_alerts_by_ids(alert_ids: List[int]) -> None:
    """
    Remove the alerts from the Case based on the alert_ids

    args:
        alert_ids (List[int]): list of alerts to remove

    returns:
        None
    """
    affected_cases = (
        db.session.query(Cases)
        .join(AlertCaseAssociation)
        .join(Alert, AlertCaseAssociation.alert_id == Alert.alert_id)
        .filter(Alert.alert_id.in_(alert_ids))
        .all()
    )

    for case in affected_cases:
        # Remove the alerts based on alert_ids
        case.alerts = [alert for alert in case.alerts if alert.alert_id not in alert_ids]

    db.session.query(AlertCaseAssociation).filter(
        AlertCaseAssociation.alert_id.in_(alert_ids)
    ).delete(synchronize_session='fetch')

    db.session.commit()


def delete_alerts(alert_ids: List[int]) -> tuple[bool, str]:
    """
    Delete multiples alerts from the database

    args:
        alert_ids (List[int]): list of alerts to delete

    returns:
        True if deleted successfully
    """
    try:

        delete_similar_alerts_cache(alert_ids)

        delete_related_alerts_cache(alert_ids)

        remove_alerts_from_assets_by_ids(alert_ids)
        remove_alerts_from_iocs_by_ids(alert_ids)
        remove_case_alerts_by_ids(alert_ids)

        Comments.query.filter(Comments.comment_alert_id.in_(alert_ids)).delete()
        Alert.query.filter(Alert.alert_id.in_(alert_ids)).delete()

    except Exception as e:
        db.session.rollback()
        logger.exception(str(e))
        return False, "Server side error"

    return True, ""


def get_alert_status_by_name(name: str) -> AlertStatus:
    """
    Get the alert status by name

    args:
        name (str): The name of the alert status

    returns:
        AlertStatus: The alert status
    """
    return AlertStatus.query.filter(AlertStatus.status_name == name).first()


def delete_alert(alert):
    db_delete(alert)
