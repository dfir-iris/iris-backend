#  IRIS Source Code
#  Copyright (C) 2025 - DFIR-IRIS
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


from unittest import TestCase
from pathlib import Path
import gzip
import os
import tempfile
import shutil
from sqlalchemy import create_engine
from sqlalchemy import inspect
from sqlalchemy import text

from test_harness.docker import Docker
from test_harness.iris import Iris

_IRIS_PATH = Path('..')
# One name drives the whole stack. docker-compose.test.yml derives the
# container and network names from IRIS_CONTAINER_PREFIX, and passing it as the
# compose project name makes the volume `<prefix>_db_data` — which tearDown has
# to name, so it cannot be left to compose's default (the checkout directory
# name, which differs between a local clone and the CI runner). CI sets the
# prefix and both ports so this stack does not collide with the concurrently
# running test-api stack.
_CONTAINER_PREFIX = os.environ.get('IRIS_CONTAINER_PREFIX', 'iris')
_COMPOSE_PROJECT = _CONTAINER_PREFIX
_DB_CONTAINER = f'{_CONTAINER_PREFIX}_db'
_DB_HOST_PORT = os.environ.get('IRIS_DB_HOST_PORT', '5432')
_PERMISSION_CASE_ACCESS_MANAGE = 0x8000000
_PERMISSION_CUSTOM_DASHBOARDS_READ = 0x1000
_PERMISSION_CUSTOM_DASHBOARDS_WRITE = 0x2000
_PERMISSION_CUSTOM_DASHBOARDS_SHARE = 0x4000
_PERMISSION_WAR_ROOMS_READ = 0x8000
_FULL_PERMISSIONS = 0x1FFFFFFFF
_DATABASE_URL = f'postgresql+psycopg2://postgres:__MUST_BE_CHANGED__@localhost:{_DB_HOST_PORT}/iris_db'

# On v2.4.22_with_ioc (client 1, case 1, IOC 1 8.8.8.8 of type 79 in case 1):
# IOC 1 shared by cases 1 and 2, IOC 2 in case 1 only, IOC 3 in no case, and
# assets and events of both cases linked to them and to each other's assets
_SHARED_IOCS = b'''
INSERT INTO public.cases (case_id, soc_id, client_id, name, description, open_date, initial_date, user_id, owner_id,
                          status_id)
VALUES (2, 'soc2', 1, '#2 - Second', 'Second case', now(), now(), 1, 1, 0);
INSERT INTO public.ioc (ioc_id, ioc_value, ioc_type_id, ioc_description, ioc_tags, user_id, ioc_tlp_id,
                        custom_attributes)
VALUES (2, 'evil.example', 79, '', '', 1, 2, '{}'), (3, 'orphan.example', 79, '', '', 1, 2, '{}');
INSERT INTO public.ioc_link (ioc_link_id, ioc_id, case_id) VALUES (2, 1, 2), (3, 2, 1);
INSERT INTO public.case_assets (asset_id, asset_name, asset_type_id, case_id, user_id, asset_description)
VALUES (1, 'host-a', 1, 1, 1, ''), (2, 'host-b', 1, 2, 1, ''), (3, 'host-a', 1, 2, 1, '');
INSERT INTO public.ioc_asset_link (ioc_asset_link_id, ioc_id, asset_id) VALUES (1, 1, 1), (2, 1, 2), (3, 2, 2), (4, 3, 1);
INSERT INTO public.cases_events (event_id, case_id, event_title, event_date, event_added, user_id, event_tz,
                                 event_date_wtz)
VALUES (1, 1, 'event of case 1', now(), now(), 1, '+00:00', now()),
       (2, 2, 'event of case 2', now(), now(), 1, '+00:00', now());
INSERT INTO public.case_events_ioc (id, event_id, ioc_id, case_id) VALUES (1, 1, 1, 1), (2, 2, 1, 2), (3, 2, 2, 2);
INSERT INTO public.case_events_assets (id, event_id, asset_id, case_id)
VALUES (1, 1, 1, 1), (2, 2, 1, 2), (3, 2, 1, 2), (4, 1, 2, 1);
SELECT setval('public.cases_case_id_seq', 2), setval('public.ioc_ioc_id_seq', 3),
       setval('public.ioc_link_ioc_link_id_seq', 3), setval('public.case_assets_asset_id_seq', 3),
       setval('public.ioc_asset_link_ioc_asset_link_id_seq', 4), setval('public.cases_events_event_id_seq', 2),
       setval('public.case_events_ioc_id_seq', 3), setval('public.case_events_assets_id_seq', 4);
'''

# On v2.4.22_with_ioc: IOC 1 shared by cases 1, 2 and 3, commented in cases 1 and 2
_COMMENTED_SHARED_IOC = b'''
INSERT INTO public.cases (case_id, soc_id, client_id, name, description, open_date, initial_date, user_id, owner_id,
                          status_id)
VALUES (2, 'soc2', 1, '#2 - Second', 'Second case', now(), now(), 1, 1, 0),
       (3, 'soc3', 1, '#3 - Third', 'Third case', now(), now(), 1, 1, 0);
INSERT INTO public.ioc_link (ioc_link_id, ioc_id, case_id) VALUES (2, 1, 2), (3, 1, 3);
INSERT INTO public.comments (comment_id, comment_text, comment_date, comment_update_date, comment_user_id,
                             comment_case_id)
VALUES (1, 'written in case 1', now(), now(), 1, 1), (2, 'written in case 2', now(), now(), 1, 2);
INSERT INTO public.ioc_comments (id, comment_id, comment_ioc_id) VALUES (1, 1, 1), (2, 2, 1);
SELECT setval('public.cases_case_id_seq', 3), setval('public.ioc_link_ioc_link_id_seq', 3),
       setval('public.comments_comment_id_seq', 2), setval('public.ioc_comments_id_seq', 2);
'''

# On v2.4.29_empty, groups holding the dashboard permissions of IRIS 2.4.25:
# standard_user (0x1) with statistics_read (0x1000), with statistics_read,
# custom_dashboards_read (0x2000) and custom_dashboards_write (0x4000), and
# with custom_dashboards_read and custom_dashboards_share (0x8000)
_IRIS_2_4_DASHBOARD_GROUPS = b'''
INSERT INTO public.groups (group_id, group_name, group_description, group_permissions, group_auto_follow,
                           group_auto_follow_access_level)
VALUES (3, 'Statistics readers', '', 4097, false, 0), (4, 'Dashboard editors', '', 28673, false, 0),
       (5, 'Dashboard sharers', '', 40961, false, 0);
SELECT setval('public.groups_group_id_seq', 5);
'''

# On v2.4.29_empty: a dashboard of the administrator, with one widget
_IRIS_2_4_DASHBOARD = b'''
INSERT INTO public.custom_dashboard (id, name, description, owner_id, is_shared, definition)
VALUES (1, 'Alerts of the week', 'written on 2.4.29', 1, true, '{"widgets": []}');
INSERT INTO public.custom_dashboard_widget (id, dashboard_id, name, chart_type, definition, position)
VALUES (1, 1, 'New alerts', 'number', '{"chart": "number"}', 0);
SELECT setval('public.custom_dashboard_id_seq', 1), setval('public.custom_dashboard_widget_id_seq', 1);
'''

_LINKS_ACROSS_CASES = text(
    'SELECT (SELECT count(*) FROM ioc_asset_link AS link JOIN case_assets AS asset USING (asset_id) '
    'JOIN ioc USING (ioc_id) WHERE ioc.case_id IS DISTINCT FROM asset.case_id) '
    '+ (SELECT count(*) FROM case_events_ioc AS link JOIN cases_events AS event USING (event_id) '
    'JOIN ioc USING (ioc_id) WHERE ioc.case_id IS DISTINCT FROM event.case_id) '
    '+ (SELECT count(*) FROM case_events_assets AS link JOIN cases_events AS event USING (event_id) '
    'JOIN case_assets AS asset USING (asset_id) WHERE asset.case_id IS DISTINCT FROM event.case_id)'
)


class TestsDatabaseMigration(TestCase):

    def setUp(self) -> None:
        self._docker = Docker(_IRIS_PATH, 'docker-compose.test.yml', _COMPOSE_PROJECT)

    def tearDown(self):
        self._docker.compose_down()
        self._docker.volume_rm(f'{_COMPOSE_PROJECT}_db_data')

    @staticmethod
    def _extract_database_dump(name, destination_file):
        with gzip.open(f'database_dumps/{name}.gz', 'rb') as database_dump:
            shutil.copyfileobj(database_dump, destination_file)

    def _dump_database(self, name):
        with tempfile.TemporaryFile() as temporary_file:
            self._extract_database_dump(name, temporary_file)
            temporary_file.seek(0)
            self._docker.exec(_DB_CONTAINER, temporary_file, ['psql', '-U', 'postgres', '-d', 'iris_db'])

    def test_update_from_v2_4_14_should_not_fail(self):
        self._docker.compose_up('db')
        self._dump_database('v2.4.14_empty')
        self._docker.compose_up()

    def test_get_iocs_should_return_200_after_update_from_v2_4_22(self):
        self._docker.compose_up('db')
        self._dump_database('v2.4.22_empty')
        self._docker.compose_up()

        subject = Iris()
        case_identifier = subject.create_dummy_case()
        response = subject.get(f'/api/v2/cases/{case_identifier}/iocs')
        self.assertEqual(200, response.status_code)

    def test_update_from_v2_4_22_should_drop_table_ioc_links(self):
        self._docker.compose_up('db')
        self._dump_database('v2.4.22_empty')
        self._docker.compose_up()

        engine = create_engine(_DATABASE_URL)
        inspection = inspect(engine)
        logs = self._docker.extract_logs('app')
        self.assertNotIn('ioc_link', inspection.get_table_names(), logs)

    def test_update_from_v2_4_22_should_drop_table_ioc_links_when_there_is_an_ioc(self):
        self._docker.compose_up('db')
        self._dump_database('v2.4.22_with_ioc')
        self._docker.compose_up()

        engine = create_engine(_DATABASE_URL)
        inspection = inspect(engine)
        logs = self._docker.extract_logs('app')
        self.assertNotIn('ioc_link', inspection.get_table_names(), logs)

    def _run_sql(self, sql):
        with tempfile.TemporaryFile() as temporary_file:
            temporary_file.write(sql)
            temporary_file.seek(0)
            self._docker.exec(_DB_CONTAINER, temporary_file,
                              ['psql', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', 'iris_db'])

    def test_update_from_v2_4_22_should_bring_the_links_of_shared_iocs_within_their_case_without_losing_any(self):
        self._docker.compose_up('db')
        self._dump_database('v2.4.22_with_ioc')
        self._run_sql(_SHARED_IOCS)
        self._docker.compose_up()

        engine = create_engine(_DATABASE_URL)
        with engine.connect() as connection:
            across = connection.execute(_LINKS_ACROSS_CASES).scalar_one()
            ioc_asset_links = connection.execute(text(
                'SELECT asset.asset_name, asset.case_id, ioc.ioc_value, ioc.case_id FROM ioc_asset_link '
                'JOIN case_assets AS asset USING (asset_id) JOIN ioc USING (ioc_id) ORDER BY 1, 2'
            )).all()
            event_assets = connection.execute(text(
                'SELECT event_id, asset_id FROM case_events_assets ORDER BY 1, 2'
            )).all()
        logs = self._docker.extract_logs('app')
        self.assertEqual(0, across, logs)
        self.assertEqual([('host-a', 1, '8.8.8.8', 1), ('host-b', 2, '8.8.8.8', 2)],
                         [tuple(row) for row in ioc_asset_links], logs)
        self.assertEqual([(1, 1), (2, 3)], [tuple(row) for row in event_assets], logs)
        # The copies the links were re-pointed and removed from are dropped,
        # each link removed is logged
        self.assertNotIn('migration_link_backup', inspect(engine).get_table_names(), logs)
        for removed in (
            'IOC-asset link 4 across cases removed: asset 1 of case 1, IOC 3 of no case; '
            'the asset\'s case has no IOC of that type and value',
            'IOC-asset link 3 across cases removed: asset 2 of case 2, IOC 2 of case 1; '
            'the asset\'s case has no IOC of that type and value',
            'Event-asset link 4 across cases removed: event 1 of case 1, asset 2 of case 2; '
            'the event\'s case has no asset of that type and name',
            'Event-asset link 3 across cases removed: event 2 of case 2, asset 1 of case 1; '
            'the event is linked to asset 3 of its case already',
            'Event-IOC link 3 across cases removed: event 2 of case 2, IOC 2 of case 1; '
            'the event\'s case has no IOC of that type and value',
        ):
            self.assertIn(removed, logs)

    def test_update_from_v2_4_22_should_keep_the_comments_of_a_shared_ioc_in_every_case(self):
        self._docker.compose_up('db')
        self._dump_database('v2.4.22_with_ioc')
        self._run_sql(_COMMENTED_SHARED_IOC)
        self._docker.compose_up()

        engine = create_engine(_DATABASE_URL)
        with engine.connect() as connection:
            comments = connection.execute(text(
                'SELECT ioc.case_id, comment.comment_text, comment.comment_case_id FROM ioc_comments '
                'JOIN comments AS comment USING (comment_id) JOIN ioc ON ioc.ioc_id = ioc_comments.comment_ioc_id '
                'ORDER BY 1, 2'
            )).all()
            unlinked = connection.execute(text(
                'SELECT count(*) FROM comments WHERE comment_id NOT IN (SELECT comment_id FROM ioc_comments)'
            )).scalar_one()
        logs = self._docker.extract_logs('app')
        # The IOC of case 1 keeps its comments, the copies of cases 2 and 3 get theirs
        self.assertEqual([
            (1, 'written in case 1', 1), (1, 'written in case 2', 2),
            (2, 'written in case 1', 2), (2, 'written in case 2', 2),
            (3, 'written in case 1', 3), (3, 'written in case 2', 3),
        ], [tuple(row) for row in comments], logs)
        self.assertEqual(0, unlinked, logs)

    def test_update_from_v2_4_22_should_grant_case_access_manage_to_administrators_only(self):
        self._docker.compose_up('db')
        self._dump_database('v2.4.22_empty')
        self._docker.compose_up()

        engine = create_engine(_DATABASE_URL)
        with engine.connect() as connection:
            rows = connection.execute(text('SELECT group_name, group_permissions FROM groups')).all()
        permissions = {row.group_name: row.group_permissions for row in rows}
        logs = self._docker.extract_logs('app')
        self.assertTrue(permissions['Administrators'] & _PERMISSION_CASE_ACCESS_MANAGE, logs)
        self.assertFalse(permissions['Analysts'] & _PERMISSION_CASE_ACCESS_MANAGE, logs)

    def _get_group_permissions(self):
        engine = create_engine(_DATABASE_URL)
        with engine.connect() as connection:
            rows = connection.execute(text('SELECT group_name, group_permissions FROM groups')).all()
        return {row.group_name: row.group_permissions for row in rows}

    def _assert_administrators_reach_every_feature(self):
        permissions = self._get_group_permissions()
        subject = Iris()
        logs = self._docker.extract_logs('app')
        self.assertEqual(_FULL_PERMISSIONS, permissions['Administrators'], logs)
        for path in ('/api/v2/alert-clusters', '/api/v2/cluster-rules', '/api/v2/investigation-flows',
                     '/api/v2/custom-dashboards'):
            self.assertEqual(200, subject.get(path).status_code, path)

    def test_update_from_v2_4_22_should_let_administrators_reach_every_feature(self):
        self._docker.compose_up('db')
        self._dump_database('v2.4.22_empty')
        self._docker.compose_up()

        self._assert_administrators_reach_every_feature()

    def test_update_from_v2_4_29_should_not_fail(self):
        self._docker.compose_up('db')
        self._dump_database('v2.4.29_empty')
        self._docker.compose_up()

    def test_update_from_v2_4_29_should_let_administrators_reach_every_feature(self):
        self._docker.compose_up('db')
        self._dump_database('v2.4.29_empty')
        self._docker.compose_up()

        self._assert_administrators_reach_every_feature()

    def test_update_from_v2_4_29_should_give_each_group_the_dashboard_permissions_it_had(self):
        self._docker.compose_up('db')
        self._dump_database('v2.4.29_empty')
        self._run_sql(_IRIS_2_4_DASHBOARD_GROUPS)
        self._docker.compose_up()

        permissions = self._get_group_permissions()
        logs = self._docker.extract_logs('app')
        bits = (_PERMISSION_CUSTOM_DASHBOARDS_READ | _PERMISSION_CUSTOM_DASHBOARDS_WRITE
                | _PERMISSION_CUSTOM_DASHBOARDS_SHARE | _PERMISSION_WAR_ROOMS_READ)
        self.assertEqual({
            'Analysts': 0,
            'Statistics readers': _PERMISSION_CUSTOM_DASHBOARDS_READ,
            'Dashboard editors': _PERMISSION_CUSTOM_DASHBOARDS_READ | _PERMISSION_CUSTOM_DASHBOARDS_WRITE,
            'Dashboard sharers': _PERMISSION_CUSTOM_DASHBOARDS_READ | _PERMISSION_CUSTOM_DASHBOARDS_SHARE,
        }, {name: mask & bits for name, mask in permissions.items() if name != 'Administrators'}, logs)

    def test_update_from_v2_4_29_should_keep_the_custom_dashboards(self):
        self._docker.compose_up('db')
        self._dump_database('v2.4.29_empty')
        self._run_sql(_IRIS_2_4_DASHBOARD)
        self._docker.compose_up()

        dashboards = Iris().get('/api/v2/custom-dashboards').json()
        engine = create_engine(_DATABASE_URL)
        with engine.connect() as connection:
            widgets = connection.execute(text(
                'SELECT name FROM custom_dashboard_widget WHERE dashboard_id = 1'
            )).scalars().all()
        logs = self._docker.extract_logs('app')
        kept = [dashboard for dashboard in dashboards if dashboard['name'] == 'Alerts of the week']
        self.assertEqual(1, len(kept), logs)
        self.assertEqual('written on 2.4.29', kept[0]['description'])
        self.assertFalse(kept[0]['is_system'])
        self.assertEqual(['New alerts'], widgets)
