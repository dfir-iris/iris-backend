#  IRIS Source Code
#  Copyright (C) 2026 - DFIR-IRIS
#  contact@dfir-iris.org
#
#  This program is free software; you can redistribute it and/or
#  modify it under the terms of the GNU Lesser General Public
#  License as published by the Free Software Foundation; either
#  version 3 of the License, or (at your option) any later version.

"""Business layer for war rooms.

Covers war-room CRUD, membership management, case attachment, default
timeline provisioning, and ACL bootstrap. Keeps the REST blueprints
thin and lets test code call straight into the business layer without
mocking Flask.
"""

import datetime
import re

from app.business.categories import categories_resolve_id
from app.datamgmt.manage.manage_common import get_severity_by_id
from app.datamgmt.manage.manage_users_db import get_user
from app.datamgmt.war_rooms.war_rooms_db import apply_search_filter as _apply_search_filter
from app.datamgmt.war_rooms.war_rooms_db import state_priority_expr as _state_priority_expr_builder
from app.datamgmt.war_rooms.war_rooms_db import war_room_case_attachments_rows
from app.db import db
from app.iris_engine.module_handler.module_handler import call_modules_hook
from app.iris_engine.utils.tracker import track_activity
from app.models.authorization import (
    UserWarRoomEffectiveAccess,
    WarRoomAccessLevel,
)
from app.models.cases import Cases
from app.models.categories import CATEGORY_KIND_WAR_ROOM
from app.models.errors import BusinessProcessingError
from app.models.errors import ObjectNotFoundError
from app.models.war_rooms import (
    WarRoom,
    WarRoomCase,
    WarRoomMember,
    WarRoomMemberRole,
    WarRoomState,
    WarRoomTimeline,
)


_NAME_MAX_LEN = 256
_HEX_COLOR_RE = re.compile(r'^#[0-9a-fA-F]{6}$')
_VALID_STATES = {s.value for s in WarRoomState}
_VALID_ROLES = {r.value for r in WarRoomMemberRole}


def _validate_name(name):
    if not isinstance(name, str):
        raise BusinessProcessingError('War room name must be a string')
    stripped = name.strip()
    if not stripped:
        raise BusinessProcessingError('War room name is required')
    if len(stripped) > _NAME_MAX_LEN:
        raise BusinessProcessingError(
            f'War room name must be at most {_NAME_MAX_LEN} characters'
        )
    return stripped


def _validate_color(color):
    if color is None or color == '':
        return None
    if not isinstance(color, str) or not _HEX_COLOR_RE.match(color):
        raise BusinessProcessingError('Color must be a hex string like #RRGGBB')
    return color


def _validate_severity(severity_id):
    if severity_id is None:
        return None
    if isinstance(severity_id, bool) or not isinstance(severity_id, int) or get_severity_by_id(severity_id) is None:
        raise BusinessProcessingError('Unknown severity_id')
    return severity_id


def _validate_state(state):
    if state is None:
        return None
    if not isinstance(state, str) or state not in _VALID_STATES:
        raise BusinessProcessingError(
            f'State must be one of {", ".join(sorted(_VALID_STATES))}'
        )
    return state


def _validate_role(role):
    if role is None:
        return WarRoomMemberRole.responder.value
    if not isinstance(role, str) or role not in _VALID_ROLES:
        raise BusinessProcessingError(
            f'Role must be one of {", ".join(sorted(_VALID_ROLES))}'
        )
    return role


def war_room_exists(war_room_id):
    return db.session.query(
        WarRoom.query.filter_by(war_room_id=war_room_id).exists()
    ).scalar()


def war_room_get(war_room_id):
    row = WarRoom.query.filter_by(war_room_id=war_room_id).first()
    if row is None:
        raise ObjectNotFoundError()
    return row


# Sort priority for the list view: rooms an operator is actively
# working land at the top, closed rooms drop to the bottom. Archived
# rooms are handled separately (they either share a section in the SPA
# or are excluded entirely depending on the `archived` filter), so this
# ordering only needs to worry about the operational lifecycle.
_STATE_SORT_ORDER = {
    'active': 0,
    'open': 1,
    'standby': 2,
    'closed': 3,
}


def _state_priority_expr():
    return _state_priority_expr_builder(_STATE_SORT_ORDER)


def war_room_list_for_user(user_id, is_admin=False, state=None, search=None,
                           archived=None):
    """List the war rooms visible to a user.

    Admins see every row; everyone else is filtered through the
    effective-access cache (precedence already resolved: deny_all rows
    are excluded from the join).

    `archived` controls the archive lens:

      * `False` / None — the default: exclude archived rooms.
      * `True`         — return *only* archived rooms.
      * `'any'`        — return both, letting the caller decide.

    Rooms come back sorted by an operational-priority CASE (active >
    open > standby > closed) then by creation date desc, so the room
    an operator most likely needs to open is at the top of the list.
    """
    query = WarRoom.query
    if not is_admin:
        query = (
            query
            .join(UserWarRoomEffectiveAccess,
                  UserWarRoomEffectiveAccess.war_room_id == WarRoom.war_room_id)
            .filter(
                UserWarRoomEffectiveAccess.user_id == user_id,
                UserWarRoomEffectiveAccess.access_level != WarRoomAccessLevel.deny_all.value,
            )
        )

    if state is not None:
        state = _validate_state(state)
        query = query.filter(WarRoom.state == state)

    if archived == 'any':
        pass
    elif archived is True:
        query = query.filter(WarRoom.archived_at.is_not(None))
    else:
        # Default (None or False): hide archived rows so a user's main
        # list stays focused on live workspaces.
        query = query.filter(WarRoom.archived_at.is_(None))

    if search:
        needle = f'%{search.strip()}%'
        query = _apply_search_filter(query, needle)

    return (
        query
        .order_by(_state_priority_expr().asc(), WarRoom.created_at.desc())
        .all()
    )


def war_room_archive(war_room_id, archived_by_id):
    """Mark the room as archived. Idempotent: re-archiving is a no-op."""
    war_room = war_room_get(war_room_id)
    if war_room.archived_at is None:
        war_room.archived_at = datetime.datetime.utcnow()
        war_room.archived_by_id = archived_by_id
        db.session.commit()
        track_activity(f'archived war room "{war_room.name}"', war_room_id=war_room_id)
        war_room = call_modules_hook('on_postload_war_room_archive', war_room)
    return war_room


def war_room_unarchive(war_room_id):
    """Clear the archive stamp. Idempotent: unarchiving a live room is a no-op."""
    war_room = war_room_get(war_room_id)
    if war_room.archived_at is not None:
        war_room.archived_at = None
        war_room.archived_by_id = None
        db.session.commit()
        track_activity(f'unarchived war room "{war_room.name}"', war_room_id=war_room_id)
        war_room = call_modules_hook('on_postload_war_room_unarchive', war_room)
    return war_room


def war_room_create(name, description=None, state=None, severity_id=None,
                    color=None, created_by_id=None, custom_attributes=None,
                    category_id=None):
    name = _validate_name(name)
    color = _validate_color(color)
    state = _validate_state(state) or WarRoomState.open.value
    severity_id = _validate_severity(severity_id)
    category_id = categories_resolve_id(CATEGORY_KIND_WAR_ROOM, category_id)

    war_room = WarRoom()
    war_room.name = name
    war_room.description = description
    war_room.state = state
    war_room.severity_id = severity_id
    war_room.color = color
    war_room.created_by_id = created_by_id
    war_room.custom_attributes = custom_attributes
    war_room.category_id = category_id
    db.session.add(war_room)
    db.session.commit()

    # Bootstrap: creator becomes a lead member with full access.
    if created_by_id is not None:
        member = WarRoomMember()
        member.war_room_id = war_room.war_room_id
        member.user_id = created_by_id
        member.role = WarRoomMemberRole.lead.value
        member.added_by_id = created_by_id
        db.session.add(member)
        db.session.commit()

        from app.business.war_rooms_access import set_user_war_room_access
        set_user_war_room_access(
            created_by_id, war_room.war_room_id,
            WarRoomAccessLevel.full_access.value
        )

    # Every war room ships with a Main timeline so the SPA's sidebar has
    # something to land on even before the operator creates more.
    war_room_ensure_default_timeline(war_room.war_room_id,
                                     created_by_id=created_by_id)

    track_activity(f'created war room "{war_room.name}"',
                   war_room_id=war_room.war_room_id)
    war_room = call_modules_hook('on_postload_war_room_create', war_room)
    return war_room


def war_room_update(war_room_id, name=None, description=None, state=None,
                    severity_id=None, color=None, custom_attributes=None,
                    closed_by_id=None):
    war_room = war_room_get(war_room_id)

    previous_state = war_room.state
    previous_name = war_room.name
    previous = {'description': war_room.description, 'severity_id': war_room.severity_id,
                'color': war_room.color, 'custom_attributes': war_room.custom_attributes}
    if name is not None:
        war_room.name = _validate_name(name)
    if description is not None:
        war_room.description = description
    if state is not None:
        new_state = _validate_state(state)
        # State transition to / from closed flips the closed_at stamp so
        # the dashboard can report MTTR-style metrics.
        if new_state == WarRoomState.closed.value and war_room.state != WarRoomState.closed.value:
            war_room.closed_at = datetime.datetime.utcnow()
            war_room.closed_by_id = closed_by_id
        elif new_state != WarRoomState.closed.value and war_room.state == WarRoomState.closed.value:
            war_room.closed_at = None
            war_room.closed_by_id = None
        war_room.state = new_state
    if severity_id is not None:
        war_room.severity_id = severity_id
    if color is not None:
        war_room.color = _validate_color(color)
    if custom_attributes is not None:
        war_room.custom_attributes = custom_attributes

    db.session.commit()

    if war_room.name != previous_name:
        track_activity(f'renamed war room "{previous_name}" to "{war_room.name}"', war_room_id=war_room_id)
    if war_room.state != previous_state:
        track_activity(
            f'changed war room "{war_room.name}" state from {previous_state} to {war_room.state}',
            war_room_id=war_room_id,
        )
    if war_room.description != previous['description']:
        track_activity('updated war room summary', war_room_id=war_room_id)
    if war_room.severity_id != previous['severity_id']:
        severity = get_severity_by_id(war_room.severity_id) if war_room.severity_id else None
        target = severity.severity_name if severity else 'none'
        track_activity(f'set war room "{war_room.name}" severity to {target}', war_room_id=war_room_id)
    if war_room.color != previous['color'] or war_room.custom_attributes != previous['custom_attributes']:
        track_activity(f'updated war room "{war_room.name}"', war_room_id=war_room_id)
    if war_room.name != previous_name:
        # Renames the locked "War room · <name>" mirror directories.
        from app.business.war_room_note_shares import war_room_note_shares_reconcile_safe
        war_room_note_shares_reconcile_safe(war_room_id)
    war_room = call_modules_hook('on_postload_war_room_update', war_room)
    return war_room


def war_room_set_category(war_room_id, category_id):
    """File the room under a war-room category, or none (`None`).
    The caller has checked write access to the room."""
    war_room = war_room_get(war_room_id)
    category_id = categories_resolve_id(CATEGORY_KIND_WAR_ROOM, category_id)
    if war_room.category_id != category_id:
        war_room.category_id = category_id
        db.session.commit()
        target = f'category "{war_room.category.name}"' if war_room.category else 'no category'
        track_activity(f'moved war room "{war_room.name}" to {target}', war_room_id=war_room_id)
    return war_room


def war_room_delete(war_room_id):
    war_room = war_room_get(war_room_id)
    war_room_name = war_room.name
    # CASCADE on FKs drops every child row (chat, tasks, etc).
    db.session.delete(war_room)
    db.session.commit()
    # war_room_id is intentionally omitted — the row is gone, so leaving
    # the FK NULL keeps the audit entry from dangling on delete-cascade.
    track_activity(f'deleted war room "{war_room_name}"')
    call_modules_hook('on_postload_war_room_delete', war_room_id)


# ------------------------------------------------------------ Members ----

def war_room_user_label(user_id):
    """How the war-room activity names a user."""
    user = get_user(user_id) if user_id else None
    if user is None:
        return f'user #{user_id}'
    return user.name or user.user


def war_room_members_list(war_room_id):
    from app.models.authorization import User
    rows = (
        db.session.query(
            WarRoomMember.war_room_id,
            WarRoomMember.user_id,
            WarRoomMember.role,
            WarRoomMember.added_at,
            User.user.label('login'),
            User.name.label('name'),
        )
        .join(User, User.id == WarRoomMember.user_id)
        .filter(WarRoomMember.war_room_id == war_room_id)
        .order_by(WarRoomMember.added_at.asc())
        .all()
    )
    return rows


def war_room_add_member(war_room_id, user_id, role=None, added_by_id=None,
                        access_level=None):
    """Add a member and grant them ACL access in one transaction.

    `access_level` defaults to `full_access` — observers can be added
    with `read_only` explicitly. Idempotent: re-adding a member updates
    their role + ACL level instead of raising.
    """
    role = _validate_role(role)
    if access_level is None:
        access_level = WarRoomAccessLevel.full_access.value
    if access_level not in (level.value for level in WarRoomAccessLevel):
        raise BusinessProcessingError('Invalid access_level')

    existing = WarRoomMember.query.filter_by(
        war_room_id=war_room_id, user_id=user_id
    ).first()
    was_new = existing is None
    previous_role = None if was_new else existing.role
    if was_new:
        member = WarRoomMember()
        member.war_room_id = war_room_id
        member.user_id = user_id
        member.role = role
        member.added_by_id = added_by_id
        db.session.add(member)
    else:
        existing.role = role
    db.session.commit()

    from app.business.war_rooms_access import set_user_war_room_access
    set_user_war_room_access(user_id, war_room_id, access_level)

    label = war_room_user_label(user_id)
    if was_new:
        track_activity(f'added {label} to the war room as {role}', war_room_id=war_room_id)
    elif role != previous_role:
        track_activity(f'changed the war room role of {label} from {previous_role} to {role}',
                       war_room_id=war_room_id)
    call_modules_hook('on_postload_war_room_member_add',
                      {'war_room_id': war_room_id, 'user_id': user_id,
                       'role': role, 'access_level': access_level,
                       'is_new': was_new})


def war_room_remove_member(war_room_id, user_id):
    removed = WarRoomMember.query.filter_by(
        war_room_id=war_room_id, user_id=user_id
    ).delete()
    db.session.commit()

    from app.business.war_rooms_access import remove_user_war_room_access
    remove_user_war_room_access(user_id, war_room_id)

    if removed:
        track_activity(f'removed {war_room_user_label(user_id)} from the war room',
                       war_room_id=war_room_id)
    call_modules_hook('on_postload_war_room_member_remove',
                      {'war_room_id': war_room_id, 'user_id': user_id})


# ----------------------------------------------------- Case attachment ---

def war_room_cases_list(war_room_id):
    """Return the war-room's attached cases joined with everything the
    SPA needs to render a rich row in one shot:

      * `customer_id` / `customer_name`
      * `owner_id` / `owner_name` / `owner_login`
      * `open_date` / `close_date`
      * `state_id` / `state_name`
      * `task_count` (total) / `task_open_count`

    Task counts are computed via subqueries so a case with thousands of
    tasks doesn't fan out the result set. Open vs. closed is determined
    by `task_status.status_name not in ('done','closed','cancelled')`
    case-insensitively — matches what the case dashboard considers open.
    """
    return war_room_case_attachments_rows(war_room_id)


def war_room_attach_case(war_room_id, case_id, attached_by_id=None, note=None):
    """Attach a case to a war room.

    The REST layer must validate that the actor has `full_access` on
    the case *before* calling this — this layer trusts that gate and
    only enforces the war-room write level.
    """
    case = Cases.query.filter_by(case_id=case_id).first()
    if case is None:
        raise BusinessProcessingError('Case not found')

    war_room = war_room_get(war_room_id)

    existing = WarRoomCase.query.filter_by(
        war_room_id=war_room_id, case_id=case_id
    ).first()
    if existing is not None:
        # Idempotent: refresh the note + bump attached_at if provided.
        if note is not None:
            existing.note = note
        db.session.commit()
        return existing

    link = WarRoomCase()
    link.war_room_id = war_room_id
    link.case_id = case_id
    link.attached_by_id = attached_by_id
    link.note = note
    db.session.add(link)
    db.session.commit()

    track_activity(
        f'attached case "{case.name}" to war room "{war_room.name}"',
        caseid=case_id, war_room_id=war_room_id,
    )
    # If this attach raises the war room's chatbot-policy ceiling, any
    # in-flight conversation stamped at the OLD level would now be
    # running on a weaker provider than the (now-stricter) mix of
    # customers requires. Archive those conversations so the analyst
    # opens a new one under the updated policy. The loop also
    # double-checks on every send() — this hook just makes the
    # transition visible immediately rather than on the next turn.
    _archive_stale_war_room_conversations(war_room_id)

    # Shared war-room notes: extend include_future shares, then mirror
    # into the new case (best effort, never fails the attach).
    from app.business.war_room_note_shares import war_room_note_shares_on_case_attached
    war_room_note_shares_on_case_attached(war_room_id, case_id, actor_id=attached_by_id)

    link = call_modules_hook('on_postload_war_room_case_attach', link, caseid=case_id)
    return link


def _archive_stale_war_room_conversations(war_room_id: int) -> None:
    """Archive every open war-room conversation whose stamped
    restriction level is below the current resolution.

    Detach never lowers the ceiling in practice (a customer leaving
    the war room means their policy no longer binds), but it does
    invalidate the stamped level — analysts may want to continue on
    the LOOSER provider once the strict customer is gone. Rather than
    silently migrating (which we can't — the old thread's egress
    context is bound to the old provider), we archive and let the
    analyst reopen a fresh chat under the new resolution.
    """
    from datetime import datetime, timezone
    from app.iris_engine.llm.policy import resolve_for_war_room
    from app.models.case_chat import CaseChatConversation

    live = resolve_for_war_room(war_room_id)
    live_level = live.restriction_level

    stale = (
        CaseChatConversation.query
        .filter(
            CaseChatConversation.war_room_id == war_room_id,
            CaseChatConversation.archived_at.is_(None),
            CaseChatConversation.resolved_restriction_level < live_level,
        )
        .all()
    )
    if not stale:
        return
    now = datetime.now(timezone.utc)
    for conv in stale:
        conv.archived_at = now
    db.session.commit()


def war_room_detach_case(war_room_id, case_id):
    war_room = war_room_get(war_room_id)
    case = Cases.query.filter_by(case_id=case_id).first()
    deleted = WarRoomCase.query.filter_by(
        war_room_id=war_room_id, case_id=case_id
    ).delete()
    db.session.commit()
    if not deleted:
        raise ObjectNotFoundError()

    case_label = f'"{case.name}"' if case else f'#{case_id}'
    track_activity(
        f'detached case {case_label} from war room "{war_room.name}"',
        caseid=case_id, war_room_id=war_room_id,
    )
    # Remove this room's mirrors from the detached case (best effort).
    from app.business.war_room_note_shares import war_room_note_shares_on_case_detached
    war_room_note_shares_on_case_detached(war_room_id, case_id)
    call_modules_hook('on_postload_war_room_case_detach',
                      {'war_room_id': war_room_id, 'case_id': case_id},
                      caseid=case_id)


def war_rooms_for_case(case_id):
    """Return the war rooms a case is currently attached to.

    Used by the case detail page to render the "in war room" badge.
    """
    rows = (
        db.session.query(
            WarRoom.war_room_id,
            WarRoom.name,
            WarRoom.state,
            WarRoom.color,
        )
        .join(WarRoomCase, WarRoomCase.war_room_id == WarRoom.war_room_id)
        .filter(WarRoomCase.case_id == case_id)
        .order_by(WarRoom.created_at.desc())
        .all()
    )
    return rows


# --------------------------------------------- Default timeline guarantee

def war_room_people(war_room_id, readable_case_ids):
    """Return the people working on the war.

    Three lanes merged on `user_id`:
      1. Explicit members of the war room (carry their `role` here).
      2. Users with effective access to an attached case among
         `readable_case_ids` (the attached cases the caller can read).
      3. The owners of those cases (already covered by lane 2, but
         we surface them as `is_owner=True` so the SPA can promote
         them in the banner).

    Each row carries the union of source signals (`is_member`,
    `is_owner`, `case_ids`) plus the basic identity fields so the
    banner can render avatars + role hints without per-user fetches.
    """
    from app.models.authorization import (
        User,
        UserCaseEffectiveAccess,
        WarRoomAccessLevel,
    )

    readable = set(readable_case_ids or ())
    attached_case_ids = [
        r.case_id
        for r in (
            WarRoomCase.query
            .with_entities(WarRoomCase.case_id)
            .filter(WarRoomCase.war_room_id == war_room_id)
            .all()
        )
        if r.case_id in readable
    ]

    members = (
        db.session.query(
            WarRoomMember.user_id,
            WarRoomMember.role,
            User.user.label('login'),
            User.name.label('name'),
            User.email,
        )
        .join(User, User.id == WarRoomMember.user_id)
        .filter(WarRoomMember.war_room_id == war_room_id)
        .all()
    )

    case_accessors = []
    case_owners = []
    if attached_case_ids:
        case_accessors = (
            db.session.query(
                UserCaseEffectiveAccess.user_id,
                UserCaseEffectiveAccess.case_id,
                User.user.label('login'),
                User.name.label('name'),
                User.email,
            )
            .join(User, User.id == UserCaseEffectiveAccess.user_id)
            .filter(
                UserCaseEffectiveAccess.case_id.in_(attached_case_ids),
                UserCaseEffectiveAccess.access_level
                != WarRoomAccessLevel.deny_all.value,
                User.active == True,  # SQL identity comparison
            )
            .all()
        )
        case_owners = (
            db.session.query(
                Cases.owner_id.label('user_id'),
                Cases.case_id,
                User.user.label('login'),
                User.name.label('name'),
                User.email,
            )
            .join(User, User.id == Cases.owner_id)
            .filter(Cases.case_id.in_(attached_case_ids))
            .all()
        )

    people = {}
    for m in members:
        people[m.user_id] = {
            'user_id': m.user_id,
            'login': m.login,
            'name': m.name,
            'email': m.email,
            'role': m.role,
            'is_member': True,
            'is_owner': False,
            'case_ids': set(),
        }
    for row in case_accessors:
        entry = people.setdefault(row.user_id, {
            'user_id': row.user_id,
            'login': row.login,
            'name': row.name,
            'email': row.email,
            'role': None,
            'is_member': False,
            'is_owner': False,
            'case_ids': set(),
        })
        entry['case_ids'].add(row.case_id)
    for row in case_owners:
        entry = people.setdefault(row.user_id, {
            'user_id': row.user_id,
            'login': row.login,
            'name': row.name,
            'email': row.email,
            'role': None,
            'is_member': False,
            'is_owner': True,
            'case_ids': set(),
        })
        entry['is_owner'] = True
        entry['case_ids'].add(row.case_id)

    # Sort: members first (leads before responders before observers),
    # then case owners, then plain access — within each group by display
    # name so the banner reads predictably.
    role_rank = {'lead': 0, 'responder': 1, 'observer': 2}

    def sort_key(p):
        member_rank = 0 if p['is_member'] else (1 if p['is_owner'] else 2)
        role = role_rank.get(p.get('role') or '', 99)
        return (member_rank, role, (p.get('name') or p.get('login') or '').lower())

    rows = []
    for p in people.values():
        p['case_ids'] = sorted(p['case_ids'])
        rows.append(p)
    rows.sort(key=sort_key)
    return rows


def war_room_ensure_default_timeline(war_room_id, created_by_id=None):
    """Create the war room's "Main" timeline if missing. Idempotent."""
    existing = (
        WarRoomTimeline.query
        .filter_by(war_room_id=war_room_id, is_default=True)
        .first()
    )
    if existing is not None:
        return existing

    timeline = WarRoomTimeline()
    timeline.war_room_id = war_room_id
    timeline.name = 'Main'
    timeline.description = 'Default war-room timeline'
    timeline.is_default = True
    timeline.created_by_id = created_by_id
    db.session.add(timeline)
    db.session.commit()
    return timeline
