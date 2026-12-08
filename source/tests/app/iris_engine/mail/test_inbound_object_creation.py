#  IRIS Source Code
#  Copyright (C) 2026 - DFIR-IRIS
#  contact@dfir-iris.org

"""Regression tests for #1149: mail rules failed to create anything.

`_create_case_from_mail` passed `Cases()` keyword arguments it does not
take, and both object creators ran the business layer outside a request,
where the current user it records in the object history is unset (or,
under "Poll now", anonymous). The business calls are mocked; what is
checked is that the case can be built and that both run as a real user.
"""

from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from flask import g
from flask import has_request_context

from app import app as flask_app
from app.blueprints.iris_user import iris_current_user
from app.iris_engine.mail.inbound import _create_alert_from_mail
from app.iris_engine.mail.inbound import _create_case_from_mail
from app.iris_engine.mail.inbound import _mail_actor
from app.iris_engine.mail.rules import ParsedMail

_MAIL = ParsedMail(
    message_id='abc@example.org',
    from_addr='reporter@example.org',
    to_addrs=('soc@example.org',),
    subject='Suspicious login',
    body_text='Someone logged in from an unusual country',
    body_html=None,
    date=None,
    attachments=(),
)

_ACTOR = SimpleNamespace(id=7, user='analyst', name='Analyst', email='analyst@example.org')


def _rule(**overrides):
    fields = {'id': 1, 'customer_id': 3, 'assignee_user_id': 7, 'case_template_id': None, 'severity_id': 2}
    fields.update(overrides)
    return SimpleNamespace(**fields)


class TestCreateCaseFromMail(TestCase):

    def test_case_should_be_created_as_the_rule_actor(self):
        seen = {}

        def _cases_create(user, case, template_id):
            seen.update(user=user, current_user_id=iris_current_user.id, author=case.author,
                        user_id=case.user_id, template_id=template_id)
            case.case_id = 42
            return case

        with patch('app.iris_engine.mail.inbound._mail_actor', return_value=_ACTOR), \
             patch('app.business.cases.cases_create', side_effect=_cases_create):
            case_id = _create_case_from_mail(_MAIL, _rule(case_template_id=5))

        self.assertEqual(42, case_id)
        self.assertEqual({'user': _ACTOR, 'current_user_id': 7, 'author': 'analyst', 'user_id': 7, 'template_id': 5},
                         seen)

    def test_identity_should_not_outlive_the_creation(self):
        with patch('app.iris_engine.mail.inbound._mail_actor', return_value=_ACTOR), \
             patch('app.business.cases.cases_create'):
            _create_case_from_mail(_MAIL, _rule())

        self.assertFalse(has_request_context())

    def test_caller_identity_should_be_restored(self):
        caller = {'user_id': 1, 'user_login': 'administrator', 'user_name': 'Admin', 'user_email': 'admin@example.org'}
        with flask_app.app_context():
            g.auth_user = caller
            with patch('app.iris_engine.mail.inbound._mail_actor', return_value=_ACTOR), \
                 patch('app.business.cases.cases_create'):
                _create_case_from_mail(_MAIL, _rule())

            self.assertEqual(caller, g.auth_user)


class TestCreateAlertFromMail(TestCase):

    def test_alert_should_be_created_as_the_rule_actor(self):
        seen = {}

        def _alerts_create(alert, iocs, assets):
            seen.update(current_user_id=iris_current_user.id, customer_id=alert.alert_customer_id)
            alert.alert_id = 11
            return alert

        with patch('app.iris_engine.mail.inbound._mail_actor', return_value=_ACTOR), \
             patch('app.iris_engine.mail.inbound._default_status_id', return_value=1), \
             patch('app.business.alerts.alerts_create', side_effect=_alerts_create):
            alert_id = _create_alert_from_mail(_MAIL, _rule())

        self.assertEqual(11, alert_id)
        self.assertEqual({'current_user_id': 7, 'customer_id': 3}, seen)


class TestMailActor(TestCase):

    def test_missing_user_should_raise(self):
        with patch('app.models.authorization.User') as user_model:
            user_model.query.filter.return_value.first.return_value = None
            with self.assertRaises(RuntimeError):
                _mail_actor(_rule())
