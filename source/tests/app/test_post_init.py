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

"""A restart must not undo what the administrators changed (#11). The
initial accounts and data are only created on an empty database, the initial
case grants access on itself only, the administrator's email is not synced
from IRIS_ADM_EMAIL, and the reference lists are matched on their name, so an
edited description is not seeded a second time. No DB."""

from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock
from unittest.mock import call
from unittest.mock import patch

from app.models.alert_clusters import AlertClusterStatus
from app.models.alerts import AlertResolutionStatus
from app.models.alerts import AlertStatus
from app.models.alerts import Severity
from app.models.authorization import CaseAccessLevel
from app.models.cases import CaseClassification
from app.models.cases import CaseState
from app.models.evidences import EvidenceTypes
from app.models.iocs import Tlp
from app.models.models import CustomAttribute
from app.models.models import IocType
from app.models.models import IrisHook
from app.models.models import Languages
from app.models.models import TaskStatus
from app.post_init import PostInit
from app.post_init import create_safe_alert_cluster_status
from app.post_init import create_safe_alert_resolution_status
from app.post_init import create_safe_alert_status
from app.post_init import create_safe_attributes
from app.post_init import create_safe_case
from app.post_init import create_safe_case_states
from app.post_init import create_safe_evidence_types
from app.post_init import create_safe_hooks
from app.post_init import create_safe_ioctypes
from app.post_init import create_safe_languages
from app.post_init import create_safe_severities
from app.post_init import create_safe_task_status
from app.post_init import create_safe_tlp

_MODULE = 'app.post_init'
_EDITED = 'Edited by an administrator'

# (seeder, model, lookup column, seeded value, column an administrator edits)
_EDITABLE_ROWS = [
    (create_safe_ioctypes, IocType, 'type_name', 'domain', 'type_description'),
    (create_safe_tlp, Tlp, 'tlp_name', 'amber', 'tlp_bscolor'),
    (create_safe_severities, Severity, 'severity_name', 'High', 'severity_description'),
    (create_safe_alert_status, AlertStatus, 'status_name', 'Closed', 'status_description'),
    (create_safe_alert_cluster_status, AlertClusterStatus, 'status_name', 'Open', 'status_description'),
    (create_safe_alert_resolution_status, AlertResolutionStatus, 'resolution_status_name', 'Unknown',
     'resolution_status_description'),
    (create_safe_case_states, CaseState, 'state_name', 'Containment', 'state_description'),
    (create_safe_task_status, TaskStatus, 'status_name', 'Done', 'status_bscolor'),
    (create_safe_evidence_types, EvidenceTypes, 'name', 'Logs - DNS', 'description'),
    (create_safe_languages, Languages, 'name', 'french', 'code'),
    (create_safe_attributes, CustomAttribute, 'attribute_for', 'ioc', 'attribute_description'),
    (create_safe_hooks, IrisHook, 'hook_name', 'on_postload_alert_create', 'hook_description'),
]


class _FakeQuery:

    def __init__(self, rows):
        self._rows = rows

    def filter_by(self, **kwargs):
        return _FakeQuery([row for row in self._rows
                           if all(getattr(row, column) == value for column, value in kwargs.items())])

    def first(self):
        return next(iter(self._rows), None)


class _FakeSession:

    def __init__(self):
        self.rows = []

    def query(self, model):
        return _FakeQuery([row for row in self.rows if isinstance(row, model)])

    def add(self, instance):
        self.rows.append(instance)

    def commit(self):
        pass


def _new_post_init(**configuration):
    return PostInit(SimpleNamespace(config=configuration, logger=Mock()))


class TestReferenceListsSeeding(TestCase):

    def setUp(self):
        self._session = _FakeSession()
        patch(f'{_MODULE}.db', SimpleNamespace(session=self._session)).start()
        self.addCleanup(patch.stopall)

    def _assert_edit_survives_a_restart(self, seed, model, column, value, edited_column):
        seed()
        row = self._session.query(model).filter_by(**{column: value}).first()
        setattr(row, edited_column, _EDITED)
        rows_count = len(self._session.rows)

        seed()

        self.assertEqual(rows_count, len(self._session.rows))
        self.assertEqual(_EDITED, getattr(row, edited_column))

    def test_an_edited_row_is_not_seeded_again(self):
        for seed, model, column, value, edited_column in _EDITABLE_ROWS:
            with self.subTest(model=model.__name__):
                self._session.rows.clear()
                self._assert_edit_survives_a_restart(seed, model, column, value, edited_column)

    def test_an_edited_classification_is_not_seeded_again(self):
        post_init = _new_post_init()
        self._assert_edit_survives_a_restart(post_init._create_safe_classifications, CaseClassification, 'name',
                                             'malicious-code:worm', 'name_expanded')

    def test_a_deleted_row_is_seeded_again(self):
        create_safe_ioctypes()
        rows_count = len(self._session.rows)
        self._session.rows = [row for row in self._session.rows if row.type_name != 'domain']

        create_safe_ioctypes()

        self.assertEqual(rows_count, len(self._session.rows))


class TestInitialAccountsAndData(TestCase):

    def setUp(self):
        self._organisation = SimpleNamespace(org_id=1)
        self._administrators = SimpleNamespace(group_id=1)
        self._analysts = SimpleNamespace(group_id=2)
        self._administrator = SimpleNamespace(id=1, user='administrator')
        self._client = SimpleNamespace(client_id=1)
        self._user = patch(f'{_MODULE}.User').start()
        self._create_auth_model = patch(f'{_MODULE}.create_safe_auth_model',
                                        return_value=(self._organisation, self._administrators,
                                                      self._analysts)).start()
        self._create_admin = patch.object(PostInit, '_create_safe_admin',
                                          return_value=(self._administrator, 'generated')).start()
        self._create_client = patch(f'{_MODULE}.create_safe_client', return_value=self._client).start()
        self._create_case = patch(f'{_MODULE}.create_safe_case').start()
        self.addCleanup(patch.stopall)
        self._post_init = _new_post_init(IRIS_ADM_USERNAME='administrator', IRIS_ADM_EMAIL='adm@example.org',
                                         IRIS_ADM_PASSWORD='MySuperAdminPassword!', IRIS_ADM_API_KEY='key')

    def test_the_first_boot_creates_the_accounts_and_the_initial_case(self):
        self._user.query.first.return_value = None

        result = self._post_init._create_initial_accounts_and_data()

        self.assertEqual((self._administrator, 'generated'), result)
        self._create_admin.assert_called_once_with(self._organisation, self._administrators, 'administrator',
                                                   'adm@example.org', 'MySuperAdminPassword!', 'key')
        self._create_case.assert_called_once_with(self._administrator, self._client,
                                                  [self._administrators, self._analysts])

    def test_nothing_is_created_again_once_a_user_exists(self):
        self._user.query.first.return_value = SimpleNamespace(id=1)

        result = self._post_init._create_initial_accounts_and_data()

        self.assertEqual((None, None), result)
        self._create_auth_model.assert_not_called()
        self._create_admin.assert_not_called()
        self._create_client.assert_not_called()
        self._create_case.assert_not_called()


class TestInitialCase(TestCase):

    def setUp(self):
        patch(f'{_MODULE}.db').start()
        patch(f'{_MODULE}.Cases', side_effect=lambda **kwargs: SimpleNamespace(case_id=None, **kwargs)).start()
        patch(f'{_MODULE}.case_db_save', side_effect=lambda case: setattr(case, 'case_id', 7)).start()
        self._first_case = patch(f'{_MODULE}.cases_get_first_with_customer').start()
        self._grant_group = patch(f'{_MODULE}.add_case_access_to_group').start()
        self._grant_user = patch(f'{_MODULE}.add_several_user_effective_access').start()
        self.addCleanup(patch.stopall)
        self._administrators = SimpleNamespace(group_id=1)
        self._analysts = SimpleNamespace(group_id=2)

    def _create_safe_case(self):
        create_safe_case(SimpleNamespace(id=3), SimpleNamespace(client_id=5), [self._administrators, self._analysts])

    def test_access_is_granted_on_the_created_case_only(self):
        self._first_case.return_value = None

        self._create_safe_case()

        full_access = CaseAccessLevel.full_access.value
        self.assertEqual([call(self._administrators, [7], full_access), call(self._analysts, [7], full_access)],
                         self._grant_group.call_args_list)
        self._grant_user.assert_called_once_with([3], 7, full_access)

    def test_the_access_to_an_existing_case_is_left_as_it_is(self):
        self._first_case.return_value = SimpleNamespace(case_id=1)

        self._create_safe_case()

        self._grant_group.assert_not_called()
        self._grant_user.assert_not_called()


class TestAdministrator(TestCase):

    def setUp(self):
        self._db = patch(f'{_MODULE}.db').start()
        self._user = patch(f'{_MODULE}.User').start()
        self.addCleanup(patch.stopall)

    def test_an_existing_administrator_keeps_its_email(self):
        administrator = SimpleNamespace(id=1, user='administrator', email='soc-lead@example.org')
        self._user.query.filter.return_value.first.return_value = administrator

        user, password = _new_post_init()._create_safe_admin(SimpleNamespace(org_id=1), SimpleNamespace(group_id=1),
                                                             'administrator', 'administrator@localhost', None, None)

        self.assertIs(administrator, user)
        self.assertIsNone(password)
        self.assertEqual('soc-lead@example.org', administrator.email)
        self._db.session.commit.assert_not_called()
