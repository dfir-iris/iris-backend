#  IRIS Source Code
#  Copyright (C) 2026 - DFIR-IRIS
#  contact@dfir-iris.org

"""Unit tests for binding an OIDC authorization code to the session that asked for it.

`/oidc-login` sent a nonce but `/oidc-authorize` never compared it with the ID
token, and oic's own check is skipped for requests built the way IRIS builds
them. With no PKCE either, a leaked unused code for another user could be
redeemed alongside the attacker's own valid state (RFC 9700 §4.5). The
callback now checks the nonce and sends a PKCE verifier kept in the session.
"""

import base64
import hashlib
import re
from unittest import TestCase

from oic.oic.message import IdToken

from app.blueprints.pages.login.login_routes import _oidc_id_token_nonce_refusal
from app.blueprints.pages.login.login_routes import _oidc_pkce_pair
from app.blueprints.pages.login.login_routes import _oidc_values_match

_UNRESERVED = re.compile(r'^[A-Za-z0-9\-._~]{43,128}$')


class TestPkcePair(TestCase):

    def test_challenge_is_the_s256_transform_of_the_verifier(self):
        code_verifier, code_challenge = _oidc_pkce_pair()
        digest = hashlib.sha256(code_verifier.encode('ascii')).digest()
        expected = base64.urlsafe_b64encode(digest).rstrip(b'=').decode('ascii')
        self.assertEqual(expected, code_challenge)

    def test_verifier_meets_rfc_7636(self):
        code_verifier, _ = _oidc_pkce_pair()
        self.assertRegex(code_verifier, _UNRESERVED)

    def test_each_login_gets_its_own_verifier(self):
        self.assertNotEqual(_oidc_pkce_pair()[0], _oidc_pkce_pair()[0])


class TestValuesMatch(TestCase):

    def test_equal_values_match(self):
        self.assertTrue(_oidc_values_match('abc', 'abc'))

    def test_different_values_do_not_match(self):
        self.assertFalse(_oidc_values_match('abc', 'abd'))

    def test_missing_values_never_match(self):
        """A callback reaching a session that never started a login must not
        pass because both sides are empty."""
        self.assertFalse(_oidc_values_match(None, None))
        self.assertFalse(_oidc_values_match('', ''))
        self.assertFalse(_oidc_values_match('abc', None))
        self.assertFalse(_oidc_values_match(None, 'abc'))

    def test_non_ascii_does_not_raise(self):
        self.assertFalse(_oidc_values_match('é', 'abc'))


class TestIdTokenNonce(TestCase):

    def test_matching_nonce_is_accepted(self):
        id_token = IdToken(sub='alice', nonce='session-nonce')
        self.assertIsNone(_oidc_id_token_nonce_refusal(id_token, 'session-nonce'))

    def test_nonce_from_another_login_is_refused(self):
        """The injected victim code yields an ID token carrying the victim's
        nonce, not the one in the attacker's session."""
        id_token = IdToken(sub='victim', nonce='victim-nonce')
        refusal = _oidc_id_token_nonce_refusal(id_token, 'attacker-nonce')
        self.assertIn('does not match', refusal)

    def test_missing_nonce_claim_is_refused(self):
        id_token = IdToken(sub='alice')
        self.assertIn('does not match', _oidc_id_token_nonce_refusal(id_token, 'session-nonce'))

    def test_session_without_login_in_progress_is_refused(self):
        id_token = IdToken(sub='alice', nonce='session-nonce')
        self.assertIn('no login in progress', _oidc_id_token_nonce_refusal(id_token, None))
