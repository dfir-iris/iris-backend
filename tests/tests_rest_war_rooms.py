#  IRIS Source Code
#  Copyright (C) 2026 - DFIR-IRIS
#  contact@dfir-iris.org
#
#  This program is free software; you can redistribute it and/or
#  modify it under the terms of the GNU Lesser General Public
#  License as published by the Free Software Foundation; either
#  version 3 of the License, or (at your option) any later version.

"""
Integration tests for `/api/v2/war-rooms`.

End-to-end hits against the docker-compose stack via the existing
`Iris` helper. Each test creates the dependencies it needs and the
`tearDown` clears every war room before the cases (the helper's
`clear_database` was extended to drop war rooms first so the FKs
unwind in the right order).
"""

from unittest import TestCase

from iris import Iris
from iris import IRIS_PERMISSION_SERVER_ADMINISTRATOR


class TestsRestWarRoomsCrud(TestCase):

    def setUp(self) -> None:
        self._subject = Iris()

    def tearDown(self):
        self._subject.clear_database()

    def _create(self, name='Crisis Alpha', **kwargs):
        body = {'name': name}
        body.update(kwargs)
        return self._subject.create('/api/v2/war-rooms', body)

    def test_create_should_return_201_and_the_war_room(self):
        response = self._create(description='Multi-case ransomware sweep')
        self.assertEqual(201, response.status_code)
        body = response.json()
        self.assertEqual('Crisis Alpha', body['name'])
        self.assertEqual('open', body['state'])
        self.assertIsNotNone(body['war_room_id'])
        self.assertIsNotNone(body['war_room_uuid'])

    def test_create_should_reject_empty_name(self):
        response = self._subject.create('/api/v2/war-rooms', {'name': '   '})
        self.assertEqual(400, response.status_code)

    def test_create_should_reject_invalid_color(self):
        response = self._create(color='blue')
        self.assertEqual(400, response.status_code)

    def test_create_should_accept_hex_color(self):
        response = self._create(color='#ff0044')
        self.assertEqual(201, response.status_code)
        self.assertEqual('#ff0044', response.json()['color'])

    def test_list_should_include_created_room(self):
        response = self._create(name='Listed Crisis')
        room_id = response.json()['war_room_id']
        listed = self._subject.get('/api/v2/war-rooms').json()
        ids = [r['war_room_id'] for r in listed]
        self.assertIn(room_id, ids)

    def test_list_should_filter_by_state(self):
        first = self._create(name='Open Room')
        second = self._create(name='Standby Room')
        room_id = second.json()['war_room_id']
        self._subject.patch(f'/api/v2/war-rooms/{room_id}', {'state': 'standby'})
        listed = self._subject.get('/api/v2/war-rooms',
                                    query_parameters={'state': 'standby'}).json()
        ids = [r['war_room_id'] for r in listed]
        self.assertIn(room_id, ids)
        self.assertNotIn(first.json()['war_room_id'], ids)

    def test_get_should_return_404_when_absent(self):
        response = self._subject.get('/api/v2/war-rooms/999999999')
        self.assertEqual(404, response.status_code)

    def test_patch_should_update_name(self):
        room_id = self._create().json()['war_room_id']
        response = self._subject.patch(f'/api/v2/war-rooms/{room_id}',
                                        {'name': 'Updated Name'})
        self.assertEqual(200, response.status_code)
        self.assertEqual('Updated Name', response.json()['name'])

    def test_patch_state_closed_should_stamp_closed_at(self):
        room_id = self._create().json()['war_room_id']
        response = self._subject.patch(f'/api/v2/war-rooms/{room_id}',
                                        {'state': 'closed'})
        self.assertEqual(200, response.status_code)
        body = response.json()
        self.assertEqual('closed', body['state'])
        self.assertIsNotNone(body['closed_at'])

    def test_patch_state_back_to_open_should_clear_closed_at(self):
        room_id = self._create().json()['war_room_id']
        self._subject.patch(f'/api/v2/war-rooms/{room_id}', {'state': 'closed'})
        response = self._subject.patch(f'/api/v2/war-rooms/{room_id}',
                                        {'state': 'open'})
        body = response.json()
        self.assertEqual('open', body['state'])
        self.assertIsNone(body['closed_at'])

    def test_delete_should_return_204(self):
        room_id = self._create().json()['war_room_id']
        response = self._subject.delete(f'/api/v2/war-rooms/{room_id}')
        self.assertEqual(204, response.status_code)

    def test_delete_should_succeed_when_user_activity_rows_exist(self):
        # Regression for GlitchTip #11: war_room_create writes a user_activity
        # row with war_room_id set. Without ON DELETE SET NULL on that FK,
        # deleting the room raised IntegrityError (ForeignKeyViolation).
        room_id = self._create().json()['war_room_id']
        # Patch the room to generate a second user_activity row for it.
        self._subject.patch(f'/api/v2/war-rooms/{room_id}', {'name': 'Updated'})
        response = self._subject.delete(f'/api/v2/war-rooms/{room_id}')
        self.assertEqual(204, response.status_code)


class TestsRestWarRoomsMembers(TestCase):

    def setUp(self) -> None:
        self._subject = Iris()

    def tearDown(self):
        self._subject.clear_database()

    def test_creator_should_be_lead_member(self):
        response = self._subject.create('/api/v2/war-rooms', {'name': 'A'})
        room_id = response.json()['war_room_id']
        members = self._subject.get(f'/api/v2/war-rooms/{room_id}/members').json()
        self.assertEqual(1, len(members))
        self.assertEqual('lead', members[0]['role'])


class TestsRestWarRoomsCaseAttachment(TestCase):

    def setUp(self) -> None:
        self._subject = Iris()

    def tearDown(self):
        self._subject.clear_database()

    def test_attach_case_should_return_201(self):
        room_id = self._subject.create('/api/v2/war-rooms',
                                        {'name': 'Attached'}).json()['war_room_id']
        case_id = self._subject.create_dummy_case()
        response = self._subject.create(f'/api/v2/war-rooms/{room_id}/cases',
                                         {'case_id': case_id, 'note': 'Primary'})
        self.assertEqual(201, response.status_code)
        body = response.json()
        self.assertEqual(case_id, body['case_id'])
        self.assertEqual('Primary', body['note'])

    def test_list_cases_should_include_attached_case(self):
        room_id = self._subject.create('/api/v2/war-rooms',
                                        {'name': 'Attached'}).json()['war_room_id']
        case_id = self._subject.create_dummy_case()
        self._subject.create(f'/api/v2/war-rooms/{room_id}/cases',
                              {'case_id': case_id})
        listed = self._subject.get(f'/api/v2/war-rooms/{room_id}/cases').json()
        case_ids = [c['case_id'] for c in listed]
        self.assertIn(case_id, case_ids)

    def test_attach_case_twice_should_be_idempotent(self):
        room_id = self._subject.create('/api/v2/war-rooms',
                                        {'name': 'Attached'}).json()['war_room_id']
        case_id = self._subject.create_dummy_case()
        first = self._subject.create(f'/api/v2/war-rooms/{room_id}/cases',
                                      {'case_id': case_id, 'note': 'first'})
        second = self._subject.create(f'/api/v2/war-rooms/{room_id}/cases',
                                       {'case_id': case_id, 'note': 'second'})
        self.assertEqual(201, first.status_code)
        # The second call must not raise on the unique constraint.
        self.assertEqual(201, second.status_code)
        listed = self._subject.get(f'/api/v2/war-rooms/{room_id}/cases').json()
        case_entries = [c for c in listed if c['case_id'] == case_id]
        self.assertEqual(1, len(case_entries))

    def test_detach_case_should_return_204(self):
        room_id = self._subject.create('/api/v2/war-rooms',
                                        {'name': 'Attached'}).json()['war_room_id']
        case_id = self._subject.create_dummy_case()
        self._subject.create(f'/api/v2/war-rooms/{room_id}/cases',
                              {'case_id': case_id})
        response = self._subject.delete(
            f'/api/v2/war-rooms/{room_id}/cases/{case_id}'
        )
        self.assertEqual(204, response.status_code)

    def test_case_war_rooms_endpoint_should_list_attachment(self):
        room_id = self._subject.create('/api/v2/war-rooms',
                                        {'name': 'Reverse Lookup'}).json()['war_room_id']
        case_id = self._subject.create_dummy_case()
        self._subject.create(f'/api/v2/war-rooms/{room_id}/cases',
                              {'case_id': case_id})
        listed = self._subject.get(f'/api/v2/cases/{case_id}/war-rooms').json()
        room_ids = [r['war_room_id'] for r in listed]
        self.assertIn(room_id, room_ids)


class TestsRestWarRoomsChatEdit(TestCase):
    """Author-only editing of war-room chat messages.

    The delete path deliberately grants server administrators an
    override; the edit path deliberately does not — nobody rewrites
    someone else's words. That asymmetry is easy to lose in a refactor,
    so both halves are pinned here.
    """

    def setUp(self) -> None:
        self._subject = Iris()

    def tearDown(self):
        self._subject.clear_database()

    def _room(self, name='Chat Room'):
        response = self._subject.create('/api/v2/war-rooms', {'name': name})
        return response.json()['war_room_id']

    def _post(self, room_id, body):
        response = self._subject.create(f'/api/v2/war-rooms/{room_id}/chat',
                                        {'body': body})
        return response.json()['message_id']

    def _fetch(self, room_id, message_id):
        listed = self._subject.get(f'/api/v2/war-rooms/{room_id}/chat').json()
        return next(m for m in listed if m['message_id'] == message_id)

    def test_edit_should_replace_the_body_and_stamp_edited_at(self):
        room_id = self._room()
        message_id = self._post(room_id, 'inital finding')
        response = self._subject.patch(
            f'/api/v2/war-rooms/{room_id}/chat/{message_id}',
            {'body': 'initial finding'}
        )
        self.assertEqual(200, response.status_code)
        row = self._fetch(room_id, message_id)
        self.assertEqual('initial finding', row['body'])
        # The "(edited)" tag in the UI keys off this field being set.
        self.assertIsNotNone(row['edited_at'])

    def test_message_should_not_be_flagged_edited_before_any_edit(self):
        room_id = self._room()
        message_id = self._post(room_id, 'untouched')
        self.assertIsNone(self._fetch(room_id, message_id)['edited_at'])

    def test_edit_should_reject_a_user_who_is_not_the_author(self):
        room_id = self._room()
        message_id = self._post(room_id, 'mine')
        # A server administrator has full access to every war room, so
        # this isolates the author check from the access check: the call
        # is authorised to touch the room, just not this message.
        other = self._subject.create_dummy_user(
            permissions=IRIS_PERMISSION_SERVER_ADMINISTRATOR)
        response = other.patch(
            f'/api/v2/war-rooms/{room_id}/chat/{message_id}',
            {'body': 'rewritten by someone else'}
        )
        self.assertEqual(400, response.status_code)
        row = self._fetch(room_id, message_id)
        self.assertEqual('mine', row['body'])
        self.assertIsNone(row['edited_at'])

    def test_edit_should_reject_a_deleted_message(self):
        room_id = self._room()
        message_id = self._post(room_id, 'gone')
        self._subject.delete(f'/api/v2/war-rooms/{room_id}/chat/{message_id}')
        response = self._subject.patch(
            f'/api/v2/war-rooms/{room_id}/chat/{message_id}',
            {'body': 'back from the dead'}
        )
        self.assertEqual(400, response.status_code)

    def test_edit_should_reject_an_empty_body(self):
        room_id = self._room()
        message_id = self._post(room_id, 'keep me')
        response = self._subject.patch(
            f'/api/v2/war-rooms/{room_id}/chat/{message_id}', {'body': '   '}
        )
        self.assertEqual(400, response.status_code)
        self.assertEqual('keep me', self._fetch(room_id, message_id)['body'])

    def test_edit_should_reject_a_message_from_another_war_room(self):
        room_id = self._room('Room A')
        other_room_id = self._room('Room B')
        message_id = self._post(room_id, 'scoped to room A')
        response = self._subject.patch(
            f'/api/v2/war-rooms/{other_room_id}/chat/{message_id}',
            {'body': 'cross-room write'}
        )
        self.assertEqual(404, response.status_code)
        self.assertEqual('scoped to room A',
                         self._fetch(room_id, message_id)['body'])


class TestsRestWarRoomsChatReactions(TestCase):
    """Reactions come back with who reacted, so the pill can say so."""

    def setUp(self) -> None:
        self._subject = Iris()

    def tearDown(self):
        self._subject.clear_database()

    def _message(self):
        room_id = self._subject.create('/api/v2/war-rooms', {'name': 'Chat Room'}).json()['war_room_id']
        message_id = self._subject.create(f'/api/v2/war-rooms/{room_id}/chat',
                                          {'body': 'host isolated'}).json()['message_id']
        return room_id, message_id

    def _react(self, actor, room_id, message_id, emoji='👍'):
        return actor.create(f'/api/v2/war-rooms/{room_id}/chat/{message_id}/reactions',
                            {'emoji': emoji})

    def _reactions(self, room_id, message_id):
        listed = self._subject.get(f'/api/v2/war-rooms/{room_id}/chat').json()
        return next(m for m in listed if m['message_id'] == message_id)['reactions']

    def _other_user(self):
        # A server administrator has full access to every war room.
        return self._subject.create_dummy_user(permissions=IRIS_PERMISSION_SERVER_ADMINISTRATOR)

    def test_reactions_should_name_the_user_who_reacted(self):
        room_id, message_id = self._message()
        other = self._other_user()
        self._react(other, room_id, message_id)

        users = self._reactions(room_id, message_id)[0]['users']
        self.assertEqual([{'user_id': other.get_identifier(),
                           'user_login': other.get_login(),
                           'user_name': other.get_login()}], users)

    def test_reactions_should_list_the_users_in_reaction_order(self):
        room_id, message_id = self._message()
        first = self._other_user()
        second = self._other_user()
        self._react(first, room_id, message_id)
        self._react(second, room_id, message_id)

        users = self._reactions(room_id, message_id)[0]['users']
        self.assertEqual([first.get_login(), second.get_login()],
                         [user['user_login'] for user in users])

    def test_reactions_should_keep_user_ids_in_step_with_users(self):
        room_id, message_id = self._message()
        self._react(self._other_user(), room_id, message_id)
        self._react(self._other_user(), room_id, message_id)

        reaction = self._reactions(room_id, message_id)[0]
        self.assertEqual(reaction['user_ids'], [user['user_id'] for user in reaction['users']])

    def test_reactions_should_drop_a_user_who_toggled_their_reaction_off(self):
        room_id, message_id = self._message()
        stays = self._other_user()
        leaves = self._other_user()
        self._react(stays, room_id, message_id)
        self._react(leaves, room_id, message_id)
        self._react(leaves, room_id, message_id)

        users = self._reactions(room_id, message_id)[0]['users']
        self.assertEqual([stays.get_login()], [user['user_login'] for user in users])


class TestsRestWarRoomTeamsImport(TestCase):

    def setUp(self) -> None:
        self._subject = Iris()

    def tearDown(self):
        self._subject.clear_database()

    def _room(self):
        return self._subject.create('/api/v2/war-rooms', {'name': 'Team Room'}).json()['war_room_id']

    def _group_with_a_member(self):
        group_id = self._subject.create_dummy_group(IRIS_PERMISSION_SERVER_ADMINISTRATOR)
        user = self._subject.create_dummy_user()
        self._subject.create(f'/manage/users/{user.get_identifier()}/groups/update',
                             {'groups_membership': [group_id]})
        return group_id, user

    def test_groups_should_list_the_group_with_its_members(self):
        room_id = self._room()
        group_id, user = self._group_with_a_member()
        groups = self._subject.get(f'/api/v2/war-rooms/{room_id}/teams/groups').json()
        group = next(g for g in groups if g['group_id'] == group_id)
        self.assertEqual([user.get_identifier()], group['member_ids'])

    def test_import_should_create_a_team_with_the_group_members(self):
        room_id = self._room()
        group_id, user = self._group_with_a_member()
        response = self._subject.create(f'/api/v2/war-rooms/{room_id}/teams/import', {'group_id': group_id})
        self.assertEqual(201, response.status_code)
        team = response.json()
        self.assertEqual([user.get_identifier()], team['member_ids'])
        self.assertEqual([user.get_identifier()], team['auto_added_room_member_ids'])
        members = self._subject.get(f'/api/v2/war-rooms/{room_id}/members').json()
        self.assertIn(user.get_identifier(), [m['user_id'] for m in members])

    def test_import_should_accept_another_name(self):
        room_id = self._room()
        group_id, _ = self._group_with_a_member()
        response = self._subject.create(f'/api/v2/war-rooms/{room_id}/teams/import',
                                        {'group_id': group_id, 'name': 'Blue'})
        self.assertEqual('Blue', response.json()['name'])

    def test_import_twice_should_return_400(self):
        room_id = self._room()
        group_id, _ = self._group_with_a_member()
        self._subject.create(f'/api/v2/war-rooms/{room_id}/teams/import', {'group_id': group_id})
        response = self._subject.create(f'/api/v2/war-rooms/{room_id}/teams/import', {'group_id': group_id})
        self.assertEqual(400, response.status_code)

    def test_import_should_return_404_for_an_unknown_group(self):
        room_id = self._room()
        response = self._subject.create(f'/api/v2/war-rooms/{room_id}/teams/import', {'group_id': 999999999})
        self.assertEqual(404, response.status_code)

    def test_groups_should_be_refused_to_a_user_without_war_room_write(self):
        room_id = self._room()
        user = self._subject.create_dummy_user()
        response = user.get(f'/api/v2/war-rooms/{room_id}/teams/groups')
        self.assertIn(response.status_code, (403, 404))


class TestsRestWarRoomsCaseVisibility(TestCase):
    """Reading a war room says nothing about its cases, nor reading a case
    about its war rooms: each side only lists what the caller can read."""

    _WAR_ROOMS_READ = 0x8000

    def setUp(self) -> None:
        self._subject = Iris()
        self._room_id = self._subject.create('/api/v2/war-rooms',
                                             {'name': 'Mixed Room'}).json()['war_room_id']
        self._case_id = self._subject.create_dummy_case()
        self._subject.create(f'/api/v2/war-rooms/{self._room_id}/cases', {'case_id': self._case_id})

    def tearDown(self):
        self._subject.clear_database()

    def _member(self):
        member = self._subject.create_dummy_user(permissions=self._WAR_ROOMS_READ)
        self._subject.create(f'/api/v2/war-rooms/{self._room_id}/members',
                             {'user_id': member.get_identifier()})
        return member

    def _case_responder(self):
        responder = self._subject.create_dummy_user()
        self._subject.grant_case_access(responder, self._case_id)
        return responder

    def test_list_cases_should_leave_out_a_case_the_caller_cannot_read(self):
        member = self._member()
        response = member.get(f'/api/v2/war-rooms/{self._room_id}/cases')
        self.assertEqual(200, response.status_code)
        self.assertNotIn(self._case_id, [c['case_id'] for c in response.json()])

    def test_list_cases_should_include_a_case_the_caller_can_read(self):
        member = self._member()
        self._subject.grant_case_access(member, self._case_id)
        listed = member.get(f'/api/v2/war-rooms/{self._room_id}/cases').json()
        self.assertIn(self._case_id, [c['case_id'] for c in listed])

    def test_people_should_leave_out_the_users_of_a_case_the_caller_cannot_read(self):
        responder = self._case_responder()
        member = self._member()
        response = member.get(f'/api/v2/war-rooms/{self._room_id}/people')
        self.assertEqual(200, response.status_code)
        people = response.json()
        self.assertNotIn(responder.get_identifier(), [p['user_id'] for p in people])
        self.assertTrue(all(self._case_id not in p['case_ids'] for p in people))

    def test_people_should_include_the_users_of_a_case_the_caller_can_read(self):
        responder = self._case_responder()
        member = self._member()
        self._subject.grant_case_access(member, self._case_id)
        people = member.get(f'/api/v2/war-rooms/{self._room_id}/people').json()
        self.assertIn(responder.get_identifier(), [p['user_id'] for p in people])

    def test_case_war_rooms_should_leave_out_a_room_the_caller_cannot_read(self):
        responder = self._subject.create_dummy_user(permissions=self._WAR_ROOMS_READ)
        self._subject.grant_case_access(responder, self._case_id)
        response = responder.get(f'/api/v2/cases/{self._case_id}/war-rooms')
        self.assertEqual(200, response.status_code)
        self.assertNotIn(self._room_id, [r['war_room_id'] for r in response.json()])

    def test_case_war_rooms_should_include_a_room_the_caller_can_read(self):
        member = self._member()
        self._subject.grant_case_access(member, self._case_id)
        listed = member.get(f'/api/v2/cases/{self._case_id}/war-rooms').json()
        self.assertIn(self._room_id, [r['war_room_id'] for r in listed])
