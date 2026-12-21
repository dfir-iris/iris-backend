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

import ipaddress
import json
import logging as log
import traceback
import uuid
from functools import wraps

import jwt
import requests

from flask import Request
from flask import url_for
from flask import request
from flask import render_template
from flask import session
from flask import g
from flask_login import current_user
from flask_login import login_user
from flask_wtf import FlaskForm
from jwt import PyJWKClient
from requests.auth import HTTPBasicAuth
from werkzeug.utils import redirect

from app import TEMPLATE_PATH

from app import app
from app.blueprints.responses import response_error
from app.business.auth import validate_auth_token
from app.business.auth import update_session_current_case
from app.datamgmt.case.case_db import get_case
from app.business.access_controls import access_controls_user_has_customer_access
from app.datamgmt.manage.manage_users_db import get_user
from app.blueprints.iris_user import iris_current_user
from app.business.access_controls import ac_fast_check_user_has_case_access
from app.business.access_controls import ac_fast_check_user_has_cases_access
from app.iris_engine.access_control.utils import ac_get_effective_permissions_of_user
from app.iris_engine.utils.tracker import track_activity
from app.models.authorization import Permissions
from app.models.authorization import ac_flag_match_mask
from app.models.authorization import CaseAccessLevel


def _user_has_at_least_a_required_permission(permissions: list[Permissions]):
    """
    Returns true if the user has at least one of the required permissions
    Works with session, JWT-token, and API-key authentication.

    For API-key auth via a `UserApiKey` row, the row's `scope_mask` (if
    set) is AND-ed into the user's effective permissions so an issued
    key can never exceed the reach of its owner. This is handled inside
    `_get_current_permissions_mask` — do not duplicate the mask logic
    here.
    """
    if not permissions:
        return True

    # Populate `g.auth_user_permissions` for JWT auth so the shared
    # helper below (and future callers) can hit the cache. Session and
    # API-key auth don't set `auth_token_user_id`, so this is a no-op
    # for them.
    if hasattr(g, 'auth_token_user_id') and not hasattr(g, 'auth_user_permissions'):
        user = get_user(g.auth_token_user_id)
        if not user:
            return False
        g.auth_user_permissions = ac_get_effective_permissions_of_user(user)

    # Prime session-mode cache the same way the pre-refactor code did.
    if not hasattr(g, 'auth_token_user_id') and 'permissions' not in session \
            and current_user.is_authenticated:
        session['permissions'] = ac_get_effective_permissions_of_user(current_user)

    effective_mask = _get_current_permissions_mask()
    for permission in permissions:
        if effective_mask & permission.value:
            return True
    return False


def _set_caseid_from_current_user():
    redir = False
    if current_user.ctx_case is None:
        redir = True
        current_user.ctx_case = 1
    caseid = current_user.ctx_case
    return redir, caseid


def _log_exception_and_error(e):
    log.exception(e)
    log.error(traceback.print_exc())


def _get_caseid_from_request_data(request_data, no_cid_required):
    caseid = request_data.args.get('cid', default=None, type=int)
    if caseid:
        return False, caseid, True

    if no_cid_required:
        return False, caseid, True

    js_d = None

    try:
        if request_data.content_type == 'application/json':
            js_d = request_data.get_json()

        if not js_d:
            redir, caseid = _set_caseid_from_current_user()
            return redir, caseid, True

        if 'cid' not in js_d:
            cookie_session = request_data.cookies.get('session')
            if not cookie_session:
                redir, caseid = _set_caseid_from_current_user()
                return redir, caseid, True

        caseid = js_d.get('cid')

        return False, caseid, True

    except Exception as e:
        cookie_session = request_data.cookies.get('session')
        if not cookie_session:
            redir, caseid = _set_caseid_from_current_user()
            return redir, caseid, True

        _log_exception_and_error(e)
        return True, 0, False


def _handle_no_cid_required(no_cid_required):
    if no_cid_required:
        js_d = request.get_json(silent=True)

        try:

            if type(js_d) == str:
                js_d = json.loads(js_d)

            caseid = js_d.get('cid') if type(js_d) == dict else None
            if caseid and 'cid' in request.json:
                request.json.pop('cid')

        except Exception:
            return None, False

        return caseid, True

    return None, False


def _update_denied_case(caseid):
    session['current_case'] = {
        'case_name': f'Access denied to #{caseid}',
        'case_info': '',
        'case_id': caseid,
        'access': '<i class="ml-2 text-danger mt-1 fa-solid fa-ban"></i>'
    }


def _update_current_case(caseid, restricted_access):
    if 'current_case' not in session or not isinstance(session.get('current_case'), dict):
        session['current_case'] = {
            'case_name': '',
            'case_info': '',
            'case_id': caseid,
            'access': ''
        }

    if session['current_case'].get('case_id') != caseid:
        case = get_case(caseid)
        if case:
            session['current_case'] = {
                'case_name': case.name,
                'case_info': f'(#{caseid} - {case.client.name})',
                'case_id': caseid,
                'access': restricted_access
            }


def _update_session(caseid, eaccess_level):
    restricted_access = ''
    if not eaccess_level:
        eaccess_level = [CaseAccessLevel.read_only, CaseAccessLevel.full_access]

    if CaseAccessLevel.read_only.value == eaccess_level:
        restricted_access = '<i class="ml-2 text-warning mt-1 fa-solid fa-lock" title="Read only access"></i>'

    _update_current_case(caseid, restricted_access)


# TODO would be nice to remove parameter no_cid_required
def _get_case_access(request_data, access_level, no_cid_required=False):
    redir, caseid, has_access = _get_caseid_from_request_data(request_data, no_cid_required)

    ctmp, has_access = _handle_no_cid_required(no_cid_required)
    redir = False
    if ctmp is not None:
        return redir, ctmp, has_access

    eaccess_level = ac_fast_check_user_has_case_access(iris_current_user.id, caseid, access_level)
    if eaccess_level is None and access_level:
        _update_denied_case(caseid)
        return redir, caseid, False

    _update_session(caseid, eaccess_level)

    if caseid is not None and not get_case(caseid):
        log.warning('No case found. Using default case')
        return True, 1, True

    return redir, caseid, True


def _is_csrf_token_valid():
    if request.method != 'POST':
        return True
    if request.headers.get('X-IRIS-AUTH') is not None:
        return True
    if request.headers.get('Authorization') is not None:
        return True
    cookie_session = request.cookies.get('session')
    # True in the absence of a session cookie, because no CSRF token is required for API calls
    if not cookie_session:
        return True
    form = FlaskForm()
    if not form.validate():
        return False
    # TODO not nice to have a side-effect within a 'is' method.
    if request.is_json:
        request.json.pop('csrf_token')
    return True


def _ac_return_access_denied(caseid: int = None):
    error_uuid = uuid.uuid4()
    log.warning(f"Access denied to case #{caseid} for user ID {iris_current_user.id}. Error {error_uuid}")
    return render_template('pages/error-403.html', user=iris_current_user, caseid=caseid, error_uuid=error_uuid,
                           template_folder=TEMPLATE_PATH), 403


def ac_requires_case_identifier(*access_level):
    def decorate_with_requires_case_identifier(f):
        @wraps(f)
        def wrap(*args, **kwargs):
            try:
                redir, caseid, has_access = get_case_access_from_api(request, access_level)
            except Exception as e:
                log.exception(e)
                return response_error('Invalid data. Check server logs', status=500)

            if not caseid and not redir:
                return response_error('Invalid case ID', status=404)

            if not has_access:
                return ac_api_return_access_denied(caseid=caseid)

            try:
                # The case identifier may come from the request body, where it is not typed
                caseid = int(caseid)
            except (TypeError, ValueError):
                return response_error('Invalid case ID', status=404)

            kwargs.update({'caseid': caseid})

            return f(*args, **kwargs)

        return wrap
    return decorate_with_requires_case_identifier


def get_case_access_from_api(request_data, access_level):
    redir, caseid, _ = _get_caseid_from_request_data(request_data, False)
    redir = False

    if not hasattr(iris_current_user, 'id'):
        # Anonymous request, deny access
        return False, 1, False

    eaccess_level = ac_fast_check_user_has_case_access(iris_current_user.id, caseid, access_level)
    if eaccess_level is None and access_level:
        return redir, caseid, False

    if caseid is not None and not get_case(caseid):
        log.warning('No case found. Using default case')
        return True, 1, True

    return redir, caseid, True


def not_authenticated_redirection_url(request_url: str):
    redirection_mapper = {
        "oidc_proxy": lambda: app.config.get("AUTHENTICATION_PROXY_LOGOUT_URL"),
        "local": lambda: url_for('login.login', next=request_url),
        "ldap": lambda: url_for('login.login', next=request_url),
        "oidc": lambda: url_for('login.login', next=request_url,)
    }

    return redirection_mapper.get(app.config.get("AUTHENTICATION_TYPE"))()


def ac_case_requires(*access_level):
    def inner_wrap(f):
        @wraps(f)
        def wrap(*args, **kwargs):
            if not is_user_authenticated(request):
                return redirect(not_authenticated_redirection_url(request.full_path))

            redir, caseid, has_access = _get_case_access(request, access_level)

            if not has_access:
                return _ac_return_access_denied(caseid=caseid)

            kwargs.update({"caseid": caseid, "url_redir": redir})

            return f(*args, **kwargs)

        return wrap
    return inner_wrap


# TODO try to remove option no_cid_required
def ac_requires(*permissions, no_cid_required=False):
    def inner_wrap(f):
        @wraps(f)
        def wrap(*args, **kwargs):
            if not is_user_authenticated(request):
                return redirect(not_authenticated_redirection_url(request.full_path))

            redir, caseid, _ = _get_case_access(request, [], no_cid_required=no_cid_required)
            kwargs.update({'caseid': caseid, 'url_redir': redir})

            if not _user_has_at_least_a_required_permission(permissions):
                return _ac_return_access_denied()

            return f(*args, **kwargs)
        return wrap
    return inner_wrap


def wrap_with_permission_checks(f, *permissions):
    @wraps(f)
    def wrap(*args, **kwargs):
        if not _is_csrf_token_valid():
            if 'auth_token_user_id' not in g:
                return response_error('Invalid CSRF token')

        if not is_user_authenticated(request):
            return response_error('Authentication required', status=401)

        # Set the user for token-based authentication
        if hasattr(g, 'auth_token_user_id'):
            user = get_user(g.auth_token_user_id)
            if not user:
                return response_error('User not found', status=404)

            # Create a compatibility layer for token auth
            g.token_user = user

            # Check permissions
            if not _user_has_at_least_a_required_permission(permissions):
                return response_error('Permission denied', status=403)
        else:
            # Session-based auth - use the normal approach
            if 'permissions' not in session:
                session['permissions'] = ac_get_effective_permissions_of_user(current_user)

            if not _user_has_at_least_a_required_permission(permissions):
                return response_error('Permission denied', status=403)

        return f(*args, **kwargs)

    return wrap


def ac_api_requires(*permissions):
    def inner_wrap(f):
        return wrap_with_permission_checks(f, *permissions)

    return inner_wrap


def ac_requires_client_access():
    def inner_wrap(f):
        @wraps(f)
        def wrap(*args, **kwargs):
            client_id = kwargs.get('client_id')
            if not ac_current_user_has_customer_access(client_id):
                return _ac_return_access_denied()

            return f(*args, **kwargs)
        return wrap
    return inner_wrap


def _ac_socket_case_identifier(args):
    """The case a Socket.IO event targets, read off its `case-<id>-...` channel.

    None when there is no usable channel to read: the payload is whatever
    the client sent, which need not be a dict holding a string, and some
    events are not client payloads at all (a disconnect handler is given
    the disconnect reason).
    """
    data = args[0] if args else None
    if not isinstance(data, dict):
        return None

    channel = data.get('channel')
    if not isinstance(channel, str):
        return None

    try:
        return int(channel.replace('case-', '').split('-')[0])
    except ValueError:
        return None


def ac_socket_requires(*access_level):
    def inner_wrap(f):
        @wraps(f)
        def wrap(*args, **kwargs):
            if not is_user_authenticated(request):
                return redirect(not_authenticated_redirection_url(request.full_path))

            case_id = _ac_socket_case_identifier(args)
            if case_id is None:
                return _ac_return_access_denied(caseid=0)

            access = ac_fast_check_user_has_case_access(iris_current_user.id, case_id, access_level)
            if not access:
                return _ac_return_access_denied(caseid=case_id)

            return f(*args, **kwargs)

        return wrap
    return inner_wrap


def ac_api_return_access_denied(caseid: int = None):
    user_id = iris_current_user.id if hasattr(iris_current_user, 'id') else 'Anonymous'
    error_uuid = uuid.uuid4()
    log.warning(f"EID {error_uuid} - Access denied with case #{caseid} for user ID {user_id} "
                f"accessing URI {request.full_path}")
    data = {
        'user_id': user_id,
        'case_id': caseid,
        'error_uuid': error_uuid
    }
    return response_error('Permission denied', data=data, status=403)


def ac_api_requires_client_access():
    def inner_wrap(f):
        @wraps(f)
        def wrap(*args, **kwargs):
            client_id = kwargs.get('client_id')
            if not ac_current_user_has_customer_access(client_id):
                return response_error("Permission denied", status=403)

            return f(*args, **kwargs)
        return wrap
    return inner_wrap


def _authenticate_with_email(user_email):
    user = get_user(user_email, id_key='email')
    if not user:
        log.error(f'User with email {user_email} is not registered in the IRIS')
        return False

    login_user(user)
    track_activity(f'User "{user.id}" successfully logged-in', ctx_less=True, display_in_ui=True)

    update_session_current_case(user)

    return True


# Parsed AUTHENTICATION_PROXY_TRUSTED_IPS, cached against the raw config
# string so the list isn't re-parsed (and a bad entry re-logged) on every
# request. The config is read at import time and never mutated at runtime,
# so the cache holds a single entry in practice.
_trusted_proxy_networks_cache = {}


def _trusted_proxy_networks():
    raw = (app.config.get('AUTHENTICATION_PROXY_TRUSTED_IPS') or '').strip()
    if raw in _trusted_proxy_networks_cache:
        return _trusted_proxy_networks_cache[raw]

    networks = []
    for entry in raw.split(','):
        entry = entry.strip()
        if not entry:
            continue
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            log.error(f'Ignoring unparseable AUTHENTICATION_PROXY_TRUSTED_IPS entry: {entry}')

    _trusted_proxy_networks_cache[raw] = networks
    return networks


def _request_is_from_trusted_proxy(incoming_request: Request) -> bool:
    """Whether the peer is one of the configured identity-injecting proxies.

    Fails closed on an empty list: lazy mode believes an unauthenticated
    request header, so with no way to tell a proxy from an arbitrary client
    there is no safe answer but "no" (VI-005).

    The peer is `remote_addr` — the TCP source as this process sees it — not
    anything the client can set. Deployments terminating TLS at a proxy on
    another host should list that host's address; a sidecar or localhost
    proxy is `127.0.0.1`.
    """
    networks = _trusted_proxy_networks()
    if not networks:
        return False

    peer = incoming_request.remote_addr
    if not peer:
        return False

    try:
        address = ipaddress.ip_address(peer)
    except ValueError:
        return False

    return any(address in network for network in networks)


def _oidc_proxy_authentication_process(incoming_request: Request):
    # Get the OIDC JWT authentication token from the request header
    authentication_token = incoming_request.headers.get('X-Forwarded-Access-Token', '')

    if app.config.get("AUTHENTICATION_TOKEN_VERIFY_MODE") == 'lazy':
        # Lazy mode takes the caller's identity from `X-Email` with no token
        # validation at all, so it is only sound when something in front has
        # authenticated the request and overwritten that header. Anyone who
        # can open a socket to this process can otherwise become any
        # registered user by naming them (VI-005) — so the request has to
        # arrive from a proxy the operator has declared trustworthy.
        if not _request_is_from_trusted_proxy(incoming_request):
            log.warning('Refused lazy OIDC proxy authentication from untrusted peer '
                        f'{incoming_request.remote_addr} - set AUTHENTICATION_PROXY_TRUSTED_IPS '
                        'to the address of the proxy that injects X-Email')
            return False

        user_email = incoming_request.headers.get('X-Email')

        if user_email:
            return _authenticate_with_email(user_email.split(',')[0].strip())

    elif app.config.get("AUTHENTICATION_TOKEN_VERIFY_MODE") == 'introspection':
        # Use the authentication server's token introspection endpoint in order to determine if the request is valid /
        # authenticated. The TLS_ROOT_CA is used to validate the authentication server's certificate.
        # The other solution was to skip the certificate verification, BUT as the authentication server might be
        # located on another server, this check is necessary.

        introspection_body = {"token": authentication_token}
        introspection = requests.post(
            app.config.get("AUTHENTICATION_TOKEN_INTROSPECTION_URL"),
            auth=HTTPBasicAuth(app.config.get('AUTHENTICATION_CLIENT_ID'), app.config.get('AUTHENTICATION_CLIENT_SECRET')),
            data=introspection_body,
            verify=app.config.get("TLS_ROOT_CA")
        )
        if introspection.status_code == 200:
            response_json = introspection.json()

            if response_json.get("active", False) is True:
                user_email = response_json.get("sub")
                return _authenticate_with_email(user_email=user_email)

            log.info("USER IS NOT AUTHENTICATED")
            return False

    elif app.config.get("AUTHENTICATION_TOKEN_VERIFY_MODE") == 'signature':
        # Use the JWKS urls provided by the OIDC discovery to fetch the signing keys
        # and check the signature of the token
        issuer = app.config.get("AUTHENTICATION_ISSUER")
        audience = app.config.get("AUTHENTICATION_AUDIENCE")

        # A valid signature only proves the token came from *someone* the
        # JWKS endpoint vouches for. Without pinning the issuer, a token
        # minted by another tenant of a shared IdP — or by any issuer whose
        # keys that JWKS serves — authenticates as whichever local account
        # its `sub` happens to name (VI-006). Both claims are mandatory:
        # accepting the token with either unpinned is the vulnerability, so
        # a deployment missing them must not authenticate at all.
        if not issuer or not audience:
            log.error("Refusing signature-mode authentication: AUTHENTICATION_ISSUER and "
                      "AUTHENTICATION_AUDIENCE must both be configured")
            return False

        try:
            jwks_client = PyJWKClient(app.config.get("AUTHENTICATION_JWKS_URL"))
            signing_key = jwks_client.get_signing_key_from_jwt(authentication_token)

            try:

                data = jwt.decode(
                    authentication_token,
                    signing_key.key,
                    algorithms=["RS256"],
                    audience=audience,
                    issuer=issuer,
                    options={
                        "verify_exp": app.config.get("AUTHENTICATION_VERIFY_TOKEN_EXP"),
                        # Reject a token that simply omits the claims rather
                        # than treating an absent one as nothing to check.
                        "require": ["iss", "aud", "sub"],
                    },
                )

            except jwt.ExpiredSignatureError:
                log.error("Provided token has expired")
                return False

            except jwt.InvalidIssuerError:
                log.error("Provided token was issued by an unexpected issuer")
                return False

            except jwt.InvalidAudienceError:
                log.error("Provided token was not issued for this audience")
                return False

            except jwt.MissingRequiredClaimError as e:
                log.error(f"Provided token is missing a required claim. {e.__str__()}")
                return False

        except Exception as e:
            log.error(f"Error decoding JWT. {e.__str__()}")
            return False

        # Extract the user email
        user_email = data.get("sub")
        if not user_email:
            log.error("Provided token carries an empty subject")
            return False

        return _authenticate_with_email(user_email)

    else:
        log.error("ERROR DURING TOKEN INTROSPECTION PROCESS")
        return False


def _local_authentication_process(incoming_request: Request):
    return iris_current_user.is_authenticated


def _token_authentication_process(incoming_request: Request):
    """
    Process authentication using an Authorization header with Bearer token.

    Refuses to admit a token whose carrier hasn't passed MFA when the server
    policy requires it. Without this check, an attacker holding valid
    username+password could call any `ac_api_requires`-decorated endpoint
    immediately after the initial login (which issues a step-1 token with
    `mfa_verified=False`) — bypassing the MFA challenge entirely. The flag
    pair travels in the JWT itself so we don't need to consult the DB on
    every request.

    Session revocation, by contrast, cannot be answered from the token:
    `validate_auth_token` resolves the token's `sid` against
    `user_auth_session` and returns None when that family is unknown or
    revoked (VI-004). That is one indexed lookup added to every
    authenticated request, on a path that was deliberately stateless —
    accepted knowingly, because without it logout revokes nothing.
    """
    auth_header = incoming_request.headers.get('Authorization', '')
    if not auth_header.startswith('Bearer '):
        return False

    parts = auth_header.split(' ')
    if len(parts) < 2:
        return False

    token = parts[1]
    user_data = validate_auth_token(token)

    if not user_data:
        return False

    if user_data.get('mfa_required') and not user_data.get('mfa_verified'):
        # Don't populate g.auth_user — falling through to session auth
        # would defeat the purpose. Returning False here lets the caller
        # reject the request as unauthenticated, which is the correct
        # surface for a step-1 token presented to a protected endpoint.
        return False

    # Store user data for later use. `session_id` rides along inside
    # `g.auth_user` rather than as a separate global — nothing on this
    # path revokes sessions, and the one endpoint that does (`/logout`)
    # is gated by `api_auth`, which resolves the id itself.
    g.auth_user = user_data
    g.auth_token_user_id = user_data['user_id']

    return True


def is_user_authenticated(incoming_request: Request):
    authentication_mapper = {
        "oidc_proxy": _oidc_proxy_authentication_process,
        "local": _local_authentication_process,
        "ldap": _local_authentication_process,
        "oidc": _local_authentication_process,
    }

    if _token_authentication_process(incoming_request):
        return True

    return authentication_mapper.get(app.config.get("AUTHENTICATION_TYPE"))(incoming_request)


def is_authentication_oidc():
    return app.config.get('AUTHENTICATION_TYPE') == "oidc"


def is_authentication_ldap():
    return app.config.get('AUTHENTICATION_TYPE') == "ldap"


def ac_fast_check_current_user_has_case_access(cid, access_level):
    return ac_fast_check_user_has_case_access(iris_current_user.id, cid, access_level)


def ac_fast_check_current_user_has_cases_access(case_ids, access_level) -> dict:
    """Batched `ac_fast_check_current_user_has_case_access`:
    `{case_id: access_level}` of the granted cases, constant query count."""
    return ac_fast_check_user_has_cases_access(iris_current_user.id, case_ids, access_level)


def ac_fast_check_current_user_has_war_room_access(war_room_id, access_level):
    # Late import: business.war_rooms_access imports several models that
    # also pull this module transitively. Keeping it lazy avoids the
    # circular-import trap and matches the pattern used elsewhere.
    from app.business.war_rooms_access import ac_fast_check_user_has_war_room_access
    return ac_fast_check_user_has_war_room_access(
        iris_current_user.id, war_room_id, access_level
    )


def _get_current_permissions_mask():
    # Token-based authentication
    if hasattr(g, 'auth_token_user_id'):
        if hasattr(g, 'auth_user_permissions'):
            return _apply_api_key_scope_mask(g.auth_user_permissions)

        user = get_user(g.auth_token_user_id)
        if not user:
            return 0

        perms = ac_get_effective_permissions_of_user(user)
        g.auth_user_permissions = perms
        return _apply_api_key_scope_mask(perms)

    # Session-based authentication
    perms = session.get('permissions')
    if perms is None and current_user.is_authenticated:
        perms = ac_get_effective_permissions_of_user(current_user)
        session['permissions'] = perms

    return _apply_api_key_scope_mask(perms or 0)


def _apply_api_key_scope_mask(perms: int) -> int:
    """AND the caller's effective permissions with the API-key scope mask.

    `g.api_key_row` is set by `_get_user_by_api_key` (views.py:189) when
    auth came via a UserApiKey row. If that row's `scope_mask` is set,
    it restricts the effective mask so an issued key can never expand
    permissions past the user's own. When there's no API-key context
    (session / JWT auth, or a legacy `User.api_key` compat path with no
    UserApiKey row), the caller's permissions are returned unchanged.
    """
    row = getattr(g, 'api_key_row', None)
    if row is None:
        return perms
    mask = getattr(row, 'scope_mask', None)
    if mask is None:
        return perms
    return perms & int(mask)


def ac_current_api_key_scope_mask():
    """Scope mask of the API key the request authenticated with (None:
    session, or a key without a scope)."""
    mask = getattr(getattr(g, 'api_key_row', None), 'scope_mask', None)
    return int(mask) if mask is not None else None


def ac_current_user_has_permission(permission):
    """
    Return True if current user has permission
    """
    return ac_flag_match_mask(_get_current_permissions_mask(), permission.value)


def ac_current_user_can_read_vulnerabilities():
    """`vulnerabilities_read` (or server administrator): gates every piece
    of vulnerability data, on top of the case / registry / war-room checks."""
    return ac_current_user_has_permission(Permissions.vulnerabilities_read) \
        or ac_current_user_has_permission(Permissions.server_administrator)


def ac_current_user_can_create_vulnerabilities():
    """`vulnerabilities_create` on top of `vulnerabilities_read` (or server
    administrator): add catalogue entries, record findings, track entries."""
    if ac_current_user_has_permission(Permissions.server_administrator):
        return True
    return ac_current_user_has_permission(Permissions.vulnerabilities_read) \
        and ac_current_user_has_permission(Permissions.vulnerabilities_create)


def ac_api_requires_vulnerabilities(create=False):
    """Route guard for vulnerability data; stack it under `ac_api_requires`,
    which authenticates the caller first."""
    def inner_wrap(f):
        @wraps(f)
        def wrap(*args, **kwargs):
            allowed = ac_current_user_can_create_vulnerabilities() if create \
                else ac_current_user_can_read_vulnerabilities()
            if not allowed:
                return ac_api_return_access_denied()
            return f(*args, **kwargs)
        return wrap
    return inner_wrap


def ac_current_user_has_customer_access(customer_identifier):
    return access_controls_user_has_customer_access(
        iris_current_user,
        _get_current_permissions_mask(),
        customer_identifier
    )


def ac_current_user_permissions_mask():
    """Public accessor for the caller's effective permission mask.

    Route handlers that need to pass the mask into a business-layer
    helper — e.g. the cluster-rules / investigation-flows scope
    checks — should use this rather than importing the underscored
    `_get_current_permissions_mask` directly (linters flag cross-module
    private imports, and the underscore signals module-internal use)."""
    return _get_current_permissions_mask()
