#  IRIS Source Code
#  Copyright (C) 2021 - Airbus CyberSecurity (SAS)
#  ir@cyberactionlab.net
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

import json
from pathlib import Path
import glob
import os
import random
import secrets
import string
import socket
import time

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine
from sqlalchemy import or_
from sqlalchemy_utils import create_database
from sqlalchemy_utils import database_exists

from app import bc
from app import celery
from app.business.groups import groups_get_by_name
from app.business.groups import groups_create
from app.business.organisations import organisations_get
from app.business.organisations import organisations_create
from app.db import db
from app.datamgmt.manage.manage_access_control_db import add_several_user_effective_access
from app.iris_engine.demo_builder import create_demo_cases
from app.iris_engine.access_control.utils import ac_get_mask_analyst
from app.iris_engine.access_control.utils import ac_get_mask_full_permissions
from app.iris_engine.module_handler.module_handler import check_module_health
from app.iris_engine.module_handler.module_handler import instantiate_module_from_name
from app.iris_engine.module_handler.module_handler import register_module
from app.iris_engine.demo_builder import create_demo_users
from app.models.assets import AssetsType
from app.models.assets import AnalysisStatus
from app.models.alerts import Severity
from app.models.alerts import AlertStatus
from app.models.alerts import AlertResolutionStatus
from app.models.alert_clusters import AlertClusterStatus
from app.models.authorization import CaseAccessLevel
from app.models.authorization import Group
from app.models.authorization import User
from app.models.cases import Cases
from app.models.cases import ReviewStatusList
from app.models.cases import CaseClassification
from app.models.cases import CaseState
from app.models.customers import Client
from app.models.models import ReviewStatus
from app.models.evidences import EvidenceTypes
from app.models.models import EventCategory
from app.models.models import IocType
from app.models.models import IrisHook
from app.models.models import IrisModule
from app.models.models import Languages
from app.models.models import OsType
from app.models.models import ReportType
from app.models.models import ServerSettings
from app.models.models import TaskStatus
from app.models.iocs import Tlp
from app.datamgmt.db_operations import create_safe
from app.models.models import CustomAttribute
from app.business.asset_types import create_asset_type_if_not_exists
from app.business.customers import customers_get_by_name
from app.business.customers import customers_create
from app.business.cases import cases_get_first_with_customer
from app.models.errors import ObjectNotFoundError
from app.datamgmt.iris_engine.modules_db import iris_module_disable_by_id
from app.datamgmt.manage.manage_groups_db import add_case_access_to_group
from app.datamgmt.manage.manage_users_db import add_user_to_group
from app.datamgmt.manage.manage_users_db import add_user_to_organisation
from app.datamgmt.case.case_db import case_db_save


_INITIAL_CLIENT_NAME = 'IrisInitialClient'
_ASSET_TYPES = [
    {'asset_name': 'Account', 'asset_description': 'Generic Account',
     'asset_icon_not_compromised': 'user.png', 'asset_icon_compromised': 'ioc_user.png'},
    {'asset_name': 'Firewall', 'asset_description': 'Firewall',
     'asset_icon_not_compromised': 'firewall.png', 'asset_icon_compromised': 'ioc_firewall.png'},
    {'asset_name': 'Linux - Server', 'asset_description': 'Linux server',
     'asset_icon_not_compromised': 'server.png', 'asset_icon_compromised': 'ioc_server.png'},
    {'asset_name': 'Linux - Computer', 'asset_description': 'Linux computer',
     'asset_icon_not_compromised': 'desktop.png', 'asset_icon_compromised': 'ioc_desktop.png'},
    {'asset_name': 'Linux Account', 'asset_description': 'Linux Account',
     'asset_icon_not_compromised': 'user.png', 'asset_icon_compromised': 'ioc_user.png'},
    {'asset_name': 'Mac - Computer', 'asset_description': 'Mac computer',
     'asset_icon_not_compromised': 'desktop.png', 'asset_icon_compromised': 'ioc_desktop.png'},
    {'asset_name': 'Phone - Android', 'asset_description': 'Android Phone',
     'asset_icon_not_compromised': 'phone.png', 'asset_icon_compromised': 'ioc_phone.png'},
    {'asset_name': 'Phone - IOS', 'asset_description': 'Apple Phone',
     'asset_icon_not_compromised': 'phone.png', 'asset_icon_compromised': 'ioc_phone.png'},
    {'asset_name': 'Windows - Computer', 'asset_description': 'Standard Windows Computer',
     'asset_icon_not_compromised': 'windows_desktop.png', 'asset_icon_compromised': 'ioc_windows_desktop.png'},
    {'asset_name': 'Windows - Server', 'asset_description': 'Standard Windows Server',
     'asset_icon_not_compromised': 'windows_server.png', 'asset_icon_compromised': 'ioc_windows_server.png'},
    {'asset_name': 'Windows - DC', 'asset_description': 'Domain Controller',
     'asset_icon_not_compromised': 'windows_server.png', 'asset_icon_compromised': 'ioc_windows_server.png'},
    {'asset_name': 'Router', 'asset_description': 'Router', 'asset_icon_not_compromised': 'router.png', 'asset_icon_compromised': 'ioc_router.png'},
    {'asset_name': 'Switch', 'asset_description': 'Switch', 'asset_icon_not_compromised': 'switch.png', 'asset_icon_compromised': 'ioc_switch.png'},
    {'asset_name': 'VPN', 'asset_description': 'VPN', 'asset_icon_not_compromised': 'vpn.png', 'asset_icon_compromised': 'ioc_vpn.png'},
    {'asset_name': 'WAF', 'asset_description': 'WAF', 'asset_icon_not_compromised': 'firewall.png', 'asset_icon_compromised': 'ioc_firewall.png'},
    {'asset_name': 'Windows Account - Local', 'asset_description': 'Windows Account - Local',
     'asset_icon_not_compromised': 'user.png', 'asset_icon_compromised': 'ioc_user.png'},
    {'asset_name': 'Windows Account - Local - Admin', 'asset_description': 'Windows Account - Local - Admin',
     'asset_icon_not_compromised': 'user.png', 'asset_icon_compromised': 'ioc_user.png'},
    {'asset_name': 'Windows Account - AD', 'asset_description': 'Windows Account - AD',
     'asset_icon_not_compromised': 'user.png', 'asset_icon_compromised': 'ioc_user.png'},
    {'asset_name': 'Windows Account - AD - Admin', 'asset_description': 'Windows Account - AD - Admin',
     'asset_icon_not_compromised': 'user.png', 'asset_icon_compromised': 'ioc_user.png'},
    {'asset_name': 'Windows Account - AD - krbtgt', 'asset_description': 'Windows Account - AD - krbtgt',
     'asset_icon_not_compromised': 'user.png', 'asset_icon_compromised': 'ioc_user.png'},
    {'asset_name': 'Windows Account - AD - Service', 'asset_description': 'Windows Account - AD - krbtgt',
     'asset_icon_not_compromised': 'user.png', 'asset_icon_compromised': 'ioc_user.png'}
]
_IOC_TYPES = [
    {'type_name': 'AS', 'type_description': 'Autonomous system'},
    {'type_name': 'aba-rtn', 'type_description': 'ABA routing transit number'},
    {'type_name': 'account', 'type_description': 'Account of any type'},
    {'type_name': 'anonymised', 'type_description': 'Anonymised value - described with the anonymisation object via a relationship'},
    {'type_name': 'attachment', 'type_description': 'Attachment with external information'},
    {'type_name': 'authentihash', 'type_description': 'Authenticode executable signature hash'},
    {'type_name': 'boolean', 'type_description': 'Boolean value - to be used in objects'},
    {'type_name': 'btc', 'type_description': 'Bitcoin Address'},
    {'type_name': 'campaign-id', 'type_description': 'Associated campaign ID'},
    {'type_name': 'campaign-name', 'type_description': 'Associated campaign name'},
    {'type_name': 'cdhash', 'type_description': 'An Apple Code Directory Hash, identifying a code-signed Mach-O executable file'},
    {'type_name': 'chrome-extension-id', 'type_description': 'Chrome extension id'},
    {'type_name': 'community-id', 'type_description': 'a community ID flow hashing algorithm to map multiple traffic monitors into common flow id'},
    {'type_name': 'cookie', 'type_description': 'HTTP cookie as often stored on the user web client. This can include authentication cookie or session cookie.'},
    {'type_name': 'dash', 'type_description': 'Dash Address'},
    {'type_name': 'datetime', 'type_description': 'Datetime in the ISO 8601 format'},
    {'type_name': 'dkim', 'type_description': 'DKIM public key'},
    {'type_name': 'dkim-signature', 'type_description': 'DKIM signature'},
    {'type_name': 'dns-soa-email', 'type_description': 'RFC1035 mandates that DNS zones should have a SOA (Statement Of Authority}, record that contains an email address where a PoC for the domain could be contacted. This can sometimes be used for attribution/linkage between different domains even if protected by whois privacy'},
    {'type_name': 'domain', 'type_description': 'A domain name used in the malware'},
    {'type_name': 'domain|ip', 'type_description': 'A domain name and its IP address (as found in DNS lookup}, separated by a |'},
    {'type_name': 'email', 'type_description': 'An e-mail address'},
    {'type_name': 'email-attachment', 'type_description': 'File name of the email attachment.'},
    {'type_name': 'email-body', 'type_description': 'Email body'},
    {'type_name': 'email-dst', 'type_description': 'The destination email address. Used to describe the recipient when describing an e-mail.'},
    {'type_name': 'email-dst-display-name', 'type_description': 'Email destination display name'},
    {'type_name': 'email-header', 'type_description': 'Email header'},
    {'type_name': 'email-message-id', 'type_description': 'The email message ID'},
    {'type_name': 'email-mime-boundary', 'type_description': 'The email mime boundary separating parts in a multipart email'},
    {'type_name': 'email-reply-to', 'type_description': 'Email reply to header'},
    {'type_name': 'email-src', 'type_description': 'The source email address. Used to describe the sender when describing an e-mail.'},
    {'type_name': 'email-src-display-name', 'type_description': 'Email source display name'},
    {'type_name': 'email-subject', 'type_description': 'The subject of the email'},
    {'type_name': 'email-thread-index', 'type_description': 'The email thread index header'},
    {'type_name': 'email-x-mailer', 'type_description': 'Email x-mailer header'},
    {'type_name': 'favicon-mmh3', 'type_description': 'favicon-mmh3 is the murmur3 hash of a favicon as used in Shodan.'},
    {'type_name': 'filename', 'type_description': 'Filename'},
    {'type_name': 'filename-pattern', 'type_description': 'A pattern in the name of a file'},
    {'type_name': 'filename|authentihash', 'type_description': 'A checksum in md5 format'},
    {'type_name': 'filename|impfuzzy', 'type_description': 'Import fuzzy hash - a fuzzy hash created based on the imports in the sample.'},
    {'type_name': 'filename|imphash', 'type_description': 'Import hash - a hash created based on the imports in the sample.'},
    {'type_name': 'filename|md5', 'type_description': 'A filename and an md5 hash separated by a |'},
    {'type_name': 'filename|pehash', 'type_description': 'A filename and a PEhash separated by a |'},
    {'type_name': 'filename|sha1', 'type_description': 'A filename and an sha1 hash separated by a |'},
    {'type_name': 'filename|sha224', 'type_description': 'A filename and a sha-224 hash separated by a |'},
    {'type_name': 'filename|sha256', 'type_description': 'A filename and an sha256 hash separated by a |'},
    {'type_name': 'filename|sha3-224', 'type_description': 'A filename and an sha3-224 hash separated by a |'},
    {'type_name': 'filename|sha3-256', 'type_description': 'A filename and an sha3-256 hash separated by a |'},
    {'type_name': 'filename|sha3-384', 'type_description': 'A filename and an sha3-384 hash separated by a |'},
    {'type_name': 'filename|sha3-512', 'type_description': 'A filename and an sha3-512 hash separated by a |'},
    {'type_name': 'filename|sha384', 'type_description': 'A filename and a sha-384 hash separated by a |'},
    {'type_name': 'filename|sha512', 'type_description': 'A filename and a sha-512 hash separated by a |'},
    {'type_name': 'filename|sha512/224', 'type_description': 'A filename and a sha-512/224 hash separated by a |'},
    {'type_name': 'filename|sha512/256', 'type_description': 'A filename and a sha-512/256 hash separated by a |'},
    {'type_name': 'filename|ssdeep', 'type_description': 'A checksum in ssdeep format'},
    {'type_name': 'filename|tlsh', 'type_description': 'A filename and a Trend Micro Locality Sensitive Hash separated by a |'},
    {'type_name': 'filename|vhash', 'type_description': 'A filename and a VirusTotal hash separated by a |'},
    {'type_name': 'first-name', 'type_description': 'First name of a natural person'},
    {'type_name': 'float', 'type_description': 'A floating point value.'},
    {'type_name': 'full-name', 'type_description': 'Full name of a natural person'},
    {'type_name': 'gene', 'type_description': 'GENE - Go Evtx sigNature Engine'},
    {'type_name': 'git-commit-id', 'type_description': 'A git commit ID.'},
    {'type_name': 'github-organisation', 'type_description': 'A github organisation'},
    {'type_name': 'github-repository', 'type_description': 'A github repository'},
    {'type_name': 'github-username', 'type_description': 'A github user name'},
    {'type_name': 'hassh-md5', 'type_description': 'hassh is a network fingerprinting standard which can be used to identify specific Client SSH implementations. The fingerprints can be easily stored, searched and shared in the form of an MD5 fingerprint.'},
    {'type_name': 'hasshserver-md5', 'type_description': 'hasshServer is a network fingerprinting standard which can be used to identify specific Server SSH implementations. The fingerprints can be easily stored, searched and shared in the form of an MD5 fingerprint.'},
    {'type_name': 'hex', 'type_description': 'A value in hexadecimal format'},
    {'type_name': 'hostname', 'type_description': 'A full host/dnsname of an attacker'},
    {'type_name': 'hostname|port', 'type_description': 'Hostname and port number separated by a |'},
    {'type_name': 'http-method', 'type_description': 'HTTP method used by the malware (e.g. POST, GET, …},.'},
    {'type_name': 'iban', 'type_description': 'International Bank Account Number'},
    {'type_name': 'identity-card-number', 'type_description': 'Identity card number'},
    {'type_name': 'impfuzzy', 'type_description': 'A fuzzy hash of import table of Portable Executable format'},
    {'type_name': 'imphash', 'type_description': 'Import hash - a hash created based on the imports in the sample.'},
    {'type_name': 'ip-any', 'type_description': 'A source or destination IP address of the attacker or C&C server'},
    {'type_name': 'ip-dst', 'type_description': 'A destination IP address of the attacker or C&C server'},
    {'type_name': 'ip-dst|port', 'type_description': 'IP destination and port number separated by a |'},
    {'type_name': 'ip-src', 'type_description': 'A source IP address of the attacker'},
    {'type_name': 'ip-src|port', 'type_description': 'IP source and port number separated by a |'},
    {'type_name': 'ja3-fingerprint-md5', 'type_description': 'JA3 is a method for creating SSL/TLS client fingerprints that should be easy to produce on any platform and can be easily shared for threat intelligence.'},
    {'type_name': 'jabber-id', 'type_description': 'Jabber ID'},
    {'type_name': 'jarm-fingerprint', 'type_description': 'JARM is a method for creating SSL/TLS server fingerprints.'},
    {'type_name': 'kusto-query', 'type_description': 'Kusto query - Kusto from Microsoft Azure is a service for storing and running interactive analytics over Big Data.'},
    {'type_name': 'link', 'type_description': 'Link to an external information'},
    {'type_name': 'mac-address', 'type_description': 'Mac address'},
    {'type_name': 'mac-eui-64', 'type_description': 'Mac EUI-64 address'},
    {'type_name': 'malware-sample', 'type_description': 'Attachment containing encrypted malware sample'},
    {'type_name': 'malware-type', 'type_description': 'Malware type'},
    {'type_name': 'md5', 'type_description': 'A checksum in md5 format'},
    {'type_name': 'middle-name', 'type_description': 'Middle name of a natural person'},
    {'type_name': 'mime-type', 'type_description': 'A media type (also MIME type and content type}, is a two-part identifier for file formats and format contents transmitted on the Internet'},
    {'type_name': 'mobile-application-id', 'type_description': 'The application id of a mobile application'},
    {'type_name': 'mutex', 'type_description': 'Mutex, use the format \\BaseNamedObjects<Mutex>'},
    {'type_name': 'named pipe', 'type_description': 'Named pipe, use the format .\\pipe<PipeName>'},
    {'type_name': 'other', 'type_description': 'Other attribute'},
    {'type_name': 'file-path', 'type_description': 'Path of file'},
    {'type_name': 'pattern-in-file', 'type_description': 'Pattern in file that identifies the malware'},
    {'type_name': 'pattern-in-memory', 'type_description': 'Pattern in memory dump that identifies the malware'},
    {'type_name': 'pattern-in-traffic', 'type_description': 'Pattern in network traffic that identifies the malware'},
    {'type_name': 'pdb', 'type_description': 'Microsoft Program database (PDB}, path information'},
    {'type_name': 'pehash', 'type_description': 'PEhash - a hash calculated based of certain pieces of a PE executable file'},
    {'type_name': 'pgp-private-key', 'type_description': 'A PGP private key'},
    {'type_name': 'pgp-public-key', 'type_description': 'A PGP public key'},
    {'type_name': 'phone-number', 'type_description': 'Telephone Number'},
    {'type_name': 'port', 'type_description': 'Port number'},
    {'type_name': 'process-state', 'type_description': 'State of a process'},
    {'type_name': 'prtn', 'type_description': 'Premium-Rate Telephone Number'},
    {'type_name': 'regkey', 'type_description': 'Registry key or value'},
    {'type_name': 'regkey|value', 'type_description': 'Registry value + data separated by |'},
    {'type_name': 'sha1', 'type_description': 'A checksum in sha1 format'},
    {'type_name': 'sha224', 'type_description': 'A checksum in sha-224 format'},
    {'type_name': 'sha256', 'type_description': 'A checksum in sha256 format'},
    {'type_name': 'sha3-224', 'type_description': 'A checksum in sha3-224 format'},
    {'type_name': 'sha3-256', 'type_description': 'A checksum in sha3-256 format'},
    {'type_name': 'sha3-384', 'type_description': 'A checksum in sha3-384 format'},
    {'type_name': 'sha3-512', 'type_description': 'A checksum in sha3-512 format'},
    {'type_name': 'sha384', 'type_description': 'A checksum in sha-384 format'},
    {'type_name': 'sha512', 'type_description': 'A checksum in sha-512 format'},
    {'type_name': 'sha512/224', 'type_description': 'A checksum in the sha-512/224 format'},
    {'type_name': 'sha512/256', 'type_description': 'A checksum in the sha-512/256 format'},
    {'type_name': 'sigma', 'type_description': 'Sigma - Generic Signature Format for SIEM Systems'},
    {'type_name': 'size-in-bytes', 'type_description': 'Size expressed in bytes'},
    {'type_name': 'snort', 'type_description': 'An IDS rule in Snort rule-format'},
    {'type_name': 'ssdeep', 'type_description': 'A checksum in ssdeep format'},
    {'type_name': 'ssh-fingerprint', 'type_description': 'A fingerprint of SSH key material'},
    {'type_name': 'stix2-pattern', 'type_description': 'STIX 2 pattern'},
    {'type_name': 'target-email', 'type_description': 'Attack Targets Email(s},'},
    {'type_name': 'target-external', 'type_description': 'External Target Organizations Affected by this Attack'},
    {'type_name': 'target-location', 'type_description': 'Attack Targets Physical Location(s},'},
    {'type_name': 'target-machine', 'type_description': 'Attack Targets Machine Name(s},'},
    {'type_name': 'target-org', 'type_description': 'Attack Targets Department or Organization(s},'},
    {'type_name': 'target-user', 'type_description': 'Attack Targets Username(s},'},
    {'type_name': 'telfhash', 'type_description': 'telfhash is symbol hash for ELF files, just like imphash is imports hash for PE files.'},
    {'type_name': 'text', 'type_description': 'Name, ID or a reference'},
    {'type_name': 'threat-actor', 'type_description': 'A string identifying the threat actor'},
    {'type_name': 'tlsh', 'type_description': 'A checksum in the Trend Micro Locality Sensitive Hash format'},
    {'type_name': 'travel-details', 'type_description': 'Travel details'},
    {'type_name': 'twitter-id', 'type_description': 'Twitter ID'},
    {'type_name': 'uri', 'type_description': 'Uniform Resource Identifier'},
    {'type_name': 'url', 'type_description': 'url'},
    {'type_name': 'user-agent', 'type_description': 'The user-agent used by the malware in the HTTP request.'},
    {'type_name': 'vhash', 'type_description': 'A VirusTotal checksum'},
    {'type_name': 'vulnerability', 'type_description': 'A reference to the vulnerability used in the exploit'},
    {'type_name': 'weakness', 'type_description': 'A reference to the weakness used in the exploit'},
    {'type_name': 'whois-creation-date', 'type_description': 'The date of domain’s creation, obtained from the WHOIS information.'},
    {'type_name': 'whois-registrant-email', 'type_description': 'The e-mail of a domain’s registrant, obtained from the WHOIS information.'},
    {'type_name': 'whois-registrant-name', 'type_description': 'The name of a domain’s registrant, obtained from the WHOIS information.'},
    {'type_name': 'whois-registrant-org', 'type_description': 'The org of a domain’s registrant, obtained from the WHOIS information.'},
    {'type_name': 'whois-registrant-phone', 'type_description': 'The phone number of a domain’s registrant, obtained from the WHOIS information.'},
    {'type_name': 'whois-registrar', 'type_description': 'The registrar of the domain, obtained from the WHOIS information.'},
    {'type_name': 'windows-scheduled-task', 'type_description': 'A scheduled task in windows'},
    {'type_name': 'windows-service-displayname', 'type_description': 'A windows service’s displayname, not to be confused with the windows-service-name. This is the name that applications will generally display as the service’s name in applications.'},
    {'type_name': 'windows-service-name', 'type_description': 'A windows service name. This is the name used internally by windows. Not to be confused with the windows-service-displayname.'},
    {'type_name': 'x509-fingerprint-md5', 'type_description': 'X509 fingerprint in MD5 format'},
    {'type_name': 'x509-fingerprint-sha1', 'type_description': 'X509 fingerprint in SHA-1 format'},
    {'type_name': 'x509-fingerprint-sha256', 'type_description': 'X509 fingerprint in SHA-256 format'},
    {'type_name': 'xmr', 'type_description': 'Monero Address'},
    {'type_name': 'yara', 'type_description': 'Yara signature'},
    {'type_name': 'zeek', 'type_description': 'An NIDS rule in the Zeek rule-format'}
]
_DEFAULT_ORGANISATION_NAME = 'Default Org'


def connect_to_database(host: str, port: int) -> bool:
    """Attempts to connect to a database at the specified host and port.

    Args:
        host: A string representing the hostname or IP address of the database server.
        port: An integer representing the port number to connect to.

    Returns:
        A boolean value indicating whether the connection was successful.
    """
    # Create a new socket object
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        # Try to connect to the database
        s.connect((host, port))
        # If the connection was successful, close the socket and return True
        s.close()
        return True
    except socket.error:
        # If the connection failed, close the socket and return False
        s.close()
        return False


def create_safe_db(url):
    # Create a new engine object for the specified database
    engine = create_engine(url)

    # Check if the database already exists
    if not database_exists(engine.url):
        # If the database does not exist, create it
        create_database(engine.url)

    # Dispose of the engine object
    engine.dispose()


def create_safe_hooks():
    # --- Alert
    create_safe(db.session, IrisHook, hook_name='on_postload_alert_create',
                defaults={'hook_description': 'Triggered on alert creation, after commit in DB'})

    create_safe(db.session, IrisHook, hook_name='on_postload_alert_delete',
                defaults={'hook_description': 'Triggered on alert deletion, after commit in DB'})

    create_safe(db.session, IrisHook, hook_name='on_postload_alert_update',
                defaults={'hook_description': 'Triggered on alert update, after commit in DB'})

    create_safe(db.session, IrisHook, hook_name='on_postload_alert_resolution_update',
                defaults={'hook_description': 'Triggered on alert resolution update, after commit in DB'})

    create_safe(db.session, IrisHook, hook_name='on_postload_alert_status_update',
                defaults={'hook_description': 'Triggered on alert status update, after commit in DB'})

    create_safe(db.session, IrisHook, hook_name='on_postload_alert_escalate',
                defaults={'hook_description': 'Triggered on alert escalation, after commit in DB'})

    create_safe(db.session, IrisHook, hook_name='on_postload_alert_merge',
                defaults={'hook_description': 'Triggered on alert merge, after commit in DB'})

    create_safe(db.session, IrisHook, hook_name='on_postload_alert_unmerge',
                defaults={'hook_description': 'Triggered on alert unmerge, after commit in DB'})

    create_safe(db.session, IrisHook, hook_name='on_manual_trigger_alert',
                defaults={'hook_description': 'Triggered upon user action'})

    # --- Case
    create_safe(db.session, IrisHook, hook_name='on_preload_case_create',
                defaults={'hook_description': 'Triggered on case creation, before commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_case_create',
                defaults={'hook_description': 'Triggered on case creation, after commit in DB'})

    create_safe(db.session, IrisHook, hook_name='on_preload_case_delete',
                defaults={'hook_description': 'Triggered on case deletion, before commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_case_delete',
                defaults={'hook_description': 'Triggered on case deletion, after commit in DB'})

    create_safe(db.session, IrisHook, hook_name='on_postload_case_update',
                defaults={'hook_description': 'Triggered on case update, after commit in DB'})

    create_safe(db.session, IrisHook, hook_name='on_manual_trigger_case',
                defaults={'hook_description': 'Triggered upon user action'})

    # --- Assets
    create_safe(db.session, IrisHook, hook_name='on_preload_asset_create',
                defaults={'hook_description': 'Triggered on asset creation, before commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_asset_create',
                defaults={'hook_description': 'Triggered on asset creation, after commit in DB'})

    create_safe(db.session, IrisHook, hook_name='on_preload_asset_update',
                defaults={'hook_description': 'Triggered on asset update, before commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_asset_update',
                defaults={'hook_description': 'Triggered on asset update, after commit in DB'})

    create_safe(db.session, IrisHook, hook_name='on_preload_asset_delete',
                defaults={'hook_description': 'Triggered on asset deletion, before commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_asset_delete',
                defaults={'hook_description': 'Triggered on asset deletion, after commit in DB'})

    create_safe(db.session, IrisHook, hook_name='on_manual_trigger_asset',
                defaults={'hook_description': 'Triggered upon user action'})

    # --- Notes
    create_safe(db.session, IrisHook, hook_name='on_preload_note_create',
                defaults={'hook_description': 'Triggered on note creation, before commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_note_create',
                defaults={'hook_description': 'Triggered on note creation, after commit in DB'})

    create_safe(db.session, IrisHook, hook_name='on_preload_note_update',
                defaults={'hook_description': 'Triggered on note update, before commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_note_update',
                defaults={'hook_description': 'Triggered on note update, after commit in DB'})

    create_safe(db.session, IrisHook, hook_name='on_preload_note_delete',
                defaults={'hook_description': 'Triggered on note deletion, before commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_note_delete',
                defaults={'hook_description': 'Triggered on note deletion, after commit in DB'})

    create_safe(db.session, IrisHook, hook_name='on_manual_trigger_note',
                defaults={'hook_description': 'Triggered upon user action'})

    # --- iocs
    create_safe(db.session, IrisHook, hook_name='on_preload_ioc_create',
                defaults={'hook_description': 'Triggered on ioc creation, before commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_ioc_create',
                defaults={'hook_description': 'Triggered on ioc creation, after commit in DB'})

    create_safe(db.session, IrisHook, hook_name='on_preload_ioc_update',
                defaults={'hook_description': 'Triggered on ioc update, before commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_ioc_update',
                defaults={'hook_description': 'Triggered on ioc update, after commit in DB'})

    create_safe(db.session, IrisHook, hook_name='on_preload_ioc_delete',
                defaults={'hook_description': 'Triggered on ioc deletion, before commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_ioc_delete',
                defaults={'hook_description': 'Triggered on ioc deletion, after commit in DB'})

    create_safe(db.session, IrisHook, hook_name='on_manual_trigger_ioc',
                defaults={'hook_description': 'Triggered upon user action'})

    # --- events
    create_safe(db.session, IrisHook, hook_name='on_preload_event_create',
                defaults={'hook_description': 'Triggered on event creation, before commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_event_create',
                defaults={'hook_description': 'Triggered on event creation, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_preload_event_duplicate',
                defaults={'hook_description': 'Triggered on event duplication, before commit in DB'})

    create_safe(db.session, IrisHook, hook_name='on_preload_event_update',
                defaults={'hook_description': 'Triggered on event update, before commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_event_update',
                defaults={'hook_description': 'Triggered on event update, after commit in DB'})

    create_safe(db.session, IrisHook, hook_name='on_preload_event_delete',
                defaults={'hook_description': 'Triggered on event deletion, before commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_event_delete',
                defaults={'hook_description': 'Triggered on event deletion, after commit in DB'})

    create_safe(db.session, IrisHook, hook_name='on_manual_trigger_event',
                defaults={'hook_description': 'Triggered upon user action'})

    # --- evidence
    create_safe(db.session, IrisHook, hook_name='on_preload_evidence_create',
                defaults={'hook_description': 'Triggered on evidence creation, before commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_evidence_create',
                defaults={'hook_description': 'Triggered on evidence creation, after commit in DB'})

    create_safe(db.session, IrisHook, hook_name='on_preload_evidence_update',
                defaults={'hook_description': 'Triggered on evidence update, before commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_evidence_update',
                defaults={'hook_description': 'Triggered on evidence update, after commit in DB'})

    create_safe(db.session, IrisHook, hook_name='on_preload_evidence_delete',
                defaults={'hook_description': 'Triggered on evidence deletion, before commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_evidence_delete',
                defaults={'hook_description': 'Triggered on evidence deletion, after commit in DB'})

    create_safe(db.session, IrisHook, hook_name='on_manual_trigger_evidence',
                defaults={'hook_description': 'Triggered upon user action'})

    # --- case datastore
    create_safe(db.session, IrisHook, hook_name='on_postload_datastore_file_create',
                defaults={'hook_description': 'Triggered on case datastore file upload, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_datastore_file_update',
                defaults={'hook_description': 'Triggered on case datastore file update, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_datastore_file_delete',
                defaults={'hook_description': 'Triggered on case datastore file deletion, after commit in DB'})

    create_safe(db.session, IrisHook, hook_name='on_manual_trigger_datastore_file',
                defaults={'hook_description': 'Triggered upon user action'})

    # --- tasks
    create_safe(db.session, IrisHook, hook_name='on_preload_task_create',
                defaults={'hook_description': 'Triggered on task creation, before commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_task_create',
                defaults={'hook_description': 'Triggered on task creation, after commit in DB'})

    create_safe(db.session, IrisHook, hook_name='on_preload_task_update',
                defaults={'hook_description': 'Triggered on task update, before commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_task_update',
                defaults={'hook_description': 'Triggered on task update, after commit in DB'})

    create_safe(db.session, IrisHook, hook_name='on_preload_task_delete',
                defaults={'hook_description': 'Triggered on task deletion, before commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_task_delete',
                defaults={'hook_description': 'Triggered on task deletion, after commit in DB'})

    create_safe(db.session, IrisHook, hook_name='on_manual_trigger_task',
                defaults={'hook_description': 'Triggered upon user action'})

    # --- global tasks
    create_safe(db.session, IrisHook, hook_name='on_preload_global_task_create',
                defaults={'hook_description': 'Triggered on global task creation, before commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_global_task_create',
                defaults={'hook_description': 'Triggered on global task creation, after commit in DB'})

    create_safe(db.session, IrisHook, hook_name='on_preload_global_task_update',
                defaults={'hook_description': 'Triggered on task update, before commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_global_task_update',
                defaults={'hook_description': 'Triggered on global task update, after commit in DB'})

    create_safe(db.session, IrisHook, hook_name='on_preload_global_task_delete',
                defaults={'hook_description': 'Triggered on task deletion, before commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_global_task_delete',
                defaults={'hook_description': 'Triggered on global task deletion, after commit in DB'})

    create_safe(db.session, IrisHook, hook_name='on_manual_trigger_global_task',
                defaults={'hook_description': 'Triggered upon user action'})

    # --- reports
    create_safe(db.session, IrisHook, hook_name='on_preload_report_create',
                defaults={'hook_description': 'Triggered on report creation, before generation in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_report_create',
                defaults={'hook_description': 'Triggered on report creation, before download of the document'})

    create_safe(db.session, IrisHook, hook_name='on_preload_activities_report_create',
                defaults={'hook_description': 'Triggered on activities report creation, before generation in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_activities_report_create',
                defaults={'hook_description': 'Triggered on activities report creation, before download of the document'})

    # --- comments
    create_safe(db.session, IrisHook, hook_name='on_postload_asset_commented',
                defaults={'hook_description': 'Triggered on event commented, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_asset_comment_update',
                defaults={'hook_description': 'Triggered on event comment update, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_asset_comment_delete',
                defaults={'hook_description': 'Triggered on event comment deletion, after commit in DB'})

    create_safe(db.session, IrisHook, hook_name='on_postload_evidence_commented',
                defaults={'hook_description': 'Triggered on evidence commented, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_evidence_comment_update',
                defaults={'hook_description': 'Triggered on evidence comment update, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_evidence_comment_delete',
                defaults={'hook_description': 'Triggered on evidence comment deletion, after commit in DB'})

    create_safe(db.session, IrisHook, hook_name='on_postload_task_commented',
                defaults={'hook_description': 'Triggered on task commented, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_task_comment_update',
                defaults={'hook_description': 'Triggered on task comment update, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_task_comment_delete',
                defaults={'hook_description': 'Triggered on task comment deletion, after commit in DB'})

    create_safe(db.session, IrisHook, hook_name='on_postload_ioc_commented',
                defaults={'hook_description': 'Triggered on IOC commented, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_ioc_comment_update',
                defaults={'hook_description': 'Triggered on IOC comment update, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_ioc_comment_delete',
                defaults={'hook_description': 'Triggered on IOC comment deletion, after commit in DB'})

    create_safe(db.session, IrisHook, hook_name='on_postload_event_commented',
                defaults={'hook_description': 'Triggered on event commented, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_event_comment_update',
                defaults={'hook_description': 'Triggered on event comment update, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_event_comment_delete',
                defaults={'hook_description': 'Triggered on event comment deletion, after commit in DB'})

    create_safe(db.session, IrisHook, hook_name='on_postload_note_commented',
                defaults={'hook_description': 'Triggered on note commented, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_note_comment_update',
                defaults={'hook_description': 'Triggered on note comment update, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_note_comment_delete',
                defaults={'hook_description': 'Triggered on note comment deletion, after commit in DB'})

    create_safe(db.session, IrisHook, hook_name='on_postload_alert_commented',
                defaults={'hook_description': 'Triggered on alert commented, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_alert_comment_update',
                defaults={'hook_description': 'Triggered on alert comment update, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_alert_comment_delete',
                defaults={'hook_description': 'Triggered on alert comment deletion, after commit in DB'})

    # --- War Room
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_create',
                defaults={'hook_description': 'Triggered on war room creation, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_update',
                defaults={'hook_description': 'Triggered on war room update, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_delete',
                defaults={'hook_description': 'Triggered on war room deletion, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_archive',
                defaults={'hook_description': 'Triggered on war room archival, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_unarchive',
                defaults={'hook_description': 'Triggered on war room unarchival, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_member_add',
                defaults={'hook_description': 'Triggered on war room member addition, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_member_remove',
                defaults={'hook_description': 'Triggered on war room member removal, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_case_attach',
                defaults={'hook_description': 'Triggered on case attachment to a war room, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_case_detach',
                defaults={'hook_description': 'Triggered on case detachment from a war room, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_manual_trigger_war_room',
                defaults={'hook_description': 'Triggered upon user action'})

    # --- War Room notes
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_note_create',
                defaults={'hook_description': 'Triggered on war room note creation, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_note_update',
                defaults={'hook_description': 'Triggered on war room note update, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_note_delete',
                defaults={'hook_description': 'Triggered on war room note deletion, after commit in DB'})

    # --- War Room tasks
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_task_create',
                defaults={'hook_description': 'Triggered on war room task creation, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_task_update',
                defaults={'hook_description': 'Triggered on war room task update, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_task_delete',
                defaults={'hook_description': 'Triggered on war room task deletion, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_task_close',
                defaults={'hook_description': 'Triggered on war room task close, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_task_reopen',
                defaults={'hook_description': 'Triggered on war room task reopen, after commit in DB'})

    # --- War Room chat
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_message_create',
                defaults={'hook_description': 'Triggered on war room chat message creation, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_message_update',
                defaults={'hook_description': 'Triggered on war room chat message update, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_message_delete',
                defaults={'hook_description': 'Triggered on war room chat message deletion, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_reply_create',
                defaults={'hook_description': 'Triggered on war room thread reply creation, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_reaction_toggle',
                defaults={'hook_description': 'Triggered on war room chat reaction toggle, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_message_pin',
                defaults={'hook_description': 'Triggered on war room chat message pin/unpin, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_poll_create',
                defaults={'hook_description': 'Triggered on war room chat poll creation, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_poll_vote',
                defaults={'hook_description': 'Triggered on war room chat poll vote, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_poll_close',
                defaults={'hook_description': 'Triggered on war room chat poll close, after commit in DB'})

    # --- War Room timelines
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_timeline_create',
                defaults={'hook_description': 'Triggered on war room timeline creation, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_timeline_update',
                defaults={'hook_description': 'Triggered on war room timeline update, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_timeline_delete',
                defaults={'hook_description': 'Triggered on war room timeline deletion, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_timeline_event_create',
                defaults={'hook_description': 'Triggered on war room timeline event creation, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_timeline_event_update',
                defaults={'hook_description': 'Triggered on war room timeline event update, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_timeline_event_delete',
                defaults={'hook_description': 'Triggered on war room timeline event deletion, after commit in DB'})

    # --- War Room sitreps
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_sitrep_create',
                defaults={'hook_description': 'Triggered on war room sitrep draft creation, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_sitrep_update',
                defaults={'hook_description': 'Triggered on war room sitrep update, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_sitrep_publish',
                defaults={'hook_description': 'Triggered on war room sitrep publish, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_sitrep_delete',
                defaults={'hook_description': 'Triggered on war room sitrep deletion, after commit in DB'})

    # --- War Room datastore
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_datastore_file_create',
                defaults={'hook_description': 'Triggered on war room datastore file upload, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_datastore_file_delete',
                defaults={'hook_description': 'Triggered on war room datastore file deletion, after commit in DB'})

    # --- War Room decisions
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_decision_create',
                defaults={'hook_description': 'Triggered on war room decision creation, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_decision_update',
                defaults={'hook_description': 'Triggered on war room decision update, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_decision_vote',
                defaults={'hook_description': 'Triggered on war room decision vote, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_decision_implement',
                defaults={'hook_description': 'Triggered on war room decision marked implemented, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_decision_reopen',
                defaults={'hook_description': 'Triggered on war room decision marked not implemented, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_decision_delete',
                defaults={'hook_description': 'Triggered on war room decision deletion, after commit in DB'})

    # --- War Room teams
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_team_create',
                defaults={'hook_description': 'Triggered on war room team creation, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_team_update',
                defaults={'hook_description': 'Triggered on war room team update, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_team_delete',
                defaults={'hook_description': 'Triggered on war room team deletion, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_team_member_add',
                defaults={'hook_description': 'Triggered on war room team member addition, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_team_member_remove',
                defaults={'hook_description': 'Triggered on war room team member removal, after commit in DB'})

    # --- War Room scope
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_scope_flag_update',
                defaults={'hook_description': 'Triggered on asset flag change from the war room scope, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_staged_object_create',
                defaults={'hook_description': 'Triggered on war room staged object creation, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_staged_object_update',
                defaults={'hook_description': 'Triggered on war room staged object update, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_staged_object_delete',
                defaults={'hook_description': 'Triggered on war room staged object deletion, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_staged_object_push',
                defaults={'hook_description': 'Triggered on war room staged object push to cases, after commit in DB'})

    # --- War Room task fan-out and note shares
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_task_fan_out_create',
                defaults={'hook_description': 'Triggered on war room task fan-out to cases, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_task_fan_out_delete',
                defaults={'hook_description': 'Triggered on war room task unlinked from a case, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_note_share_create',
                defaults={'hook_description': 'Triggered on war room note share creation, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_note_share_update',
                defaults={'hook_description': 'Triggered on war room note share update, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_note_share_delete',
                defaults={'hook_description': 'Triggered on war room note share deletion, after commit in DB'})

    # --- War Room vulnerabilities
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_vulnerability_track',
                defaults={'hook_description': 'Triggered on vulnerability tracked by a war room, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_vulnerability_update',
                defaults={'hook_description': 'Triggered on war room tracked vulnerability note update, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_war_room_vulnerability_untrack',
                defaults={'hook_description': 'Triggered on vulnerability no longer tracked by a war room, after commit in DB'})

    # --- Vulnerability catalogue
    create_safe(db.session, IrisHook, hook_name='on_postload_vulnerability_create',
                defaults={'hook_description': 'Triggered on vulnerability catalogue entry creation, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_vulnerability_update',
                defaults={'hook_description': 'Triggered on vulnerability catalogue entry update (cve.org sync included), after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_vulnerability_delete',
                defaults={'hook_description': 'Triggered on vulnerability catalogue entry deletion, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_vulnerability_merge',
                defaults={'hook_description': 'Triggered on vulnerability catalogue entry merge, after commit in DB'})

    # --- Vulnerability findings
    create_safe(db.session, IrisHook, hook_name='on_postload_vulnerability_finding_create',
                defaults={'hook_description': 'Triggered on vulnerability finding recorded on case or registry assets, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_vulnerability_finding_update',
                defaults={'hook_description': 'Triggered on vulnerability finding update, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_vulnerability_finding_delete',
                defaults={'hook_description': 'Triggered on vulnerability finding deletion, after commit in DB'})

    # --- Alert clusters
    create_safe(db.session, IrisHook, hook_name='on_postload_alert_cluster_create',
                defaults={'hook_description': 'Triggered on alert cluster creation, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_alert_cluster_update',
                defaults={'hook_description': 'Triggered on alert cluster update, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_alert_cluster_delete',
                defaults={'hook_description': 'Triggered on alert cluster deletion, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_alert_cluster_alert_add',
                defaults={'hook_description': 'Triggered on alert(s) linked to an alert cluster, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_alert_cluster_alert_remove',
                defaults={'hook_description': 'Triggered on alert unlinked from an alert cluster, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_alert_cluster_escalate',
                defaults={'hook_description': 'Triggered on alert cluster escalation to a case, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_alert_cluster_merge',
                defaults={'hook_description': 'Triggered on alert cluster merge into an existing case, after commit in DB'})

    # --- Notifications
    create_safe(db.session, IrisHook, hook_name='on_postload_notification_create',
                defaults={'hook_description': 'Triggered when a user receives an in-app notification, after commit in DB'})

    # --- AI workflows
    create_safe(db.session, IrisHook, hook_name='on_postload_ai_workflow_run_complete',
                defaults={'hook_description': 'Triggered when an AI workflow run ends (succeeded, failed or cancelled)'})
    create_safe(db.session, IrisHook, hook_name='on_postload_ai_suggestion_create',
                defaults={'hook_description': 'Triggered when an AI workflow creates a suggestion, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_ai_suggestion_accept',
                defaults={'hook_description': 'Triggered when an analyst accepts or answers an AI suggestion, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_ai_suggestion_dismiss',
                defaults={'hook_description': 'Triggered when an analyst dismisses an AI suggestion, after commit in DB'})

    # --- Investigation graph
    create_safe(db.session, IrisHook, hook_name='on_postload_graph_edge_create',
                defaults={'hook_description': 'Triggered on investigation graph edge creation, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_graph_edge_update',
                defaults={'hook_description': 'Triggered on investigation graph edge update, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_graph_edge_delete',
                defaults={'hook_description': 'Triggered on investigation graph edge deletion, after commit in DB'})
    create_safe(db.session, IrisHook, hook_name='on_postload_graph_node_create',
                defaults={'hook_description': 'Triggered on investigation graph free node creation, after commit in DB'})


def create_safe_languages():
    """Creates new Language objects if they do not already exist.

    This function creates new Language objects with the specified name and code
    if they do not already exist in the database.

    """
    # Create new Language objects for each language
    create_safe(db.session, Languages, name="french", defaults={'code': "FR"})
    create_safe(db.session, Languages, name="english", defaults={'code': "EN"})
    create_safe(db.session, Languages, name="german", defaults={'code': "DE"})
    create_safe(db.session, Languages, name="bulgarian", defaults={'code': "BG"})
    create_safe(db.session, Languages, name="croatian", defaults={'code': "HR"})
    create_safe(db.session, Languages, name="danish", defaults={'code': "DK"})
    create_safe(db.session, Languages, name="dutch", defaults={'code': "NL"})
    create_safe(db.session, Languages, name="estonian", defaults={'code': "EE"})
    create_safe(db.session, Languages, name="finnish", defaults={'code': "FI"})
    create_safe(db.session, Languages, name="greek", defaults={'code': "GR"})
    create_safe(db.session, Languages, name="hungarian", defaults={'code': "HU"})
    create_safe(db.session, Languages, name="irish", defaults={'code': "IE"})
    create_safe(db.session, Languages, name="italian", defaults={'code': "IT"})
    create_safe(db.session, Languages, name="latvian", defaults={'code': "LV"})
    create_safe(db.session, Languages, name="lithuanian", defaults={'code': "LT"})
    create_safe(db.session, Languages, name="maltese", defaults={'code': "MT"})
    create_safe(db.session, Languages, name="polish", defaults={'code': "PL"})
    create_safe(db.session, Languages, name="portuguese", defaults={'code': "PT"})
    create_safe(db.session, Languages, name="romanian", defaults={'code': "RO"})
    create_safe(db.session, Languages, name="slovak", defaults={'code': "SK"})
    create_safe(db.session, Languages, name="slovenian", defaults={'code': "SI"})
    create_safe(db.session, Languages, name="spanish", defaults={'code': "ES"})
    create_safe(db.session, Languages, name="swedish", defaults={'code': "SE"})
    create_safe(db.session, Languages, name="indian", defaults={'code': "IN"})
    create_safe(db.session, Languages, name="chinese", defaults={'code': "CN"})
    create_safe(db.session, Languages, name="korean", defaults={'code': "KR"})
    create_safe(db.session, Languages, name="arabic", defaults={'code': "AR"})
    create_safe(db.session, Languages, name="japanese", defaults={'code': "JP"})
    create_safe(db.session, Languages, name="turkish", defaults={'code': "TR"})
    create_safe(db.session, Languages, name="vietnamese", defaults={'code': "VN"})
    create_safe(db.session, Languages, name="thai", defaults={'code': "TH"})
    create_safe(db.session, Languages, name="hebrew", defaults={'code': "IL"})
    create_safe(db.session, Languages, name="czech", defaults={'code': "CZ"})
    create_safe(db.session, Languages, name="norwegian", defaults={'code': "NO"})
    create_safe(db.session, Languages, name="brazilian", defaults={'code': "BR"})
    create_safe(db.session, Languages, name="ukrainian", defaults={'code': "UA"})
    create_safe(db.session, Languages, name="catalan", defaults={'code': "CA"})
    create_safe(db.session, Languages, name="serbian", defaults={'code': "RS"})
    create_safe(db.session, Languages, name="persian", defaults={'code': "IR"})
    create_safe(db.session, Languages, name="afrikaans", defaults={'code': "ZA"})
    create_safe(db.session, Languages, name="albanian", defaults={'code': "AL"})
    create_safe(db.session, Languages, name="armenian", defaults={'code': "AM"})


def create_safe_events_cats():
    """Creates new EventCategory objects if they do not already exist.

    This function creates new EventCategory objects with the specified name
    if they do not already exist in the database.

    """
    # Create new EventCategory objects for each category
    create_safe(db.session, EventCategory, name="Unspecified")
    create_safe(db.session, EventCategory, name="Legitimate")
    create_safe(db.session, EventCategory, name="Remediation")
    create_safe(db.session, EventCategory, name="Initial Access")
    create_safe(db.session, EventCategory, name="Execution")
    create_safe(db.session, EventCategory, name="Persistence")
    create_safe(db.session, EventCategory, name="Privilege Escalation")
    create_safe(db.session, EventCategory, name="Defense Evasion")
    create_safe(db.session, EventCategory, name="Credential Access")
    create_safe(db.session, EventCategory, name="Discovery")
    create_safe(db.session, EventCategory, name="Lateral Movement")
    create_safe(db.session, EventCategory, name="Collection")
    create_safe(db.session, EventCategory, name="Command and Control")
    create_safe(db.session, EventCategory, name="Exfiltration")
    create_safe(db.session, EventCategory, name="Impact")


def create_safe_analysis_status():
    """Creates new AnalysisStatus objects if they do not already exist.

    This function creates new AnalysisStatus objects with the specified name
    if they do not already exist in the database.

    """
    # Create new AnalysisStatus objects for each status
    create_safe(db.session, AnalysisStatus, name='Unspecified')
    create_safe(db.session, AnalysisStatus, name='To be done')
    create_safe(db.session, AnalysisStatus, name='Started')
    create_safe(db.session, AnalysisStatus, name='Pending')
    create_safe(db.session, AnalysisStatus, name='Canceled')
    create_safe(db.session, AnalysisStatus, name='Done')


def create_safe_task_status():
    """Creates new TaskStatus objects if they do not already exist.

    This function creates new TaskStatus objects with the specified status name,
    status description, and Bootstrap color if they do not already exist in the database.

    """
    # Create new TaskStatus objects for each status
    create_safe(db.session, TaskStatus, status_name='To do', defaults={'status_description': "", 'status_bscolor': "danger"})
    create_safe(db.session, TaskStatus, status_name='In progress', defaults={'status_description': "", 'status_bscolor': "warning"})
    create_safe(db.session, TaskStatus, status_name='On hold', defaults={'status_description': "", 'status_bscolor': "muted"})
    create_safe(db.session, TaskStatus, status_name='Done', defaults={'status_description': "", 'status_bscolor': "success"})
    create_safe(db.session, TaskStatus, status_name='Canceled', defaults={'status_description': "", 'status_bscolor': "muted"})


def create_safe_severities():
    """Creates new Severity objects if they do not already exist.

    This function creates new Severity objects with the specified severity name
    and severity description if they do not already exist in the database.

    """
    # Create new Severity objects for each severity level
    create_safe(db.session, Severity, severity_name='Unspecified', defaults={'severity_description': "Unspecified"})
    create_safe(db.session, Severity, severity_name='Informational', defaults={'severity_description': "Informational"})
    create_safe(db.session, Severity, severity_name='Low', defaults={'severity_description': "Low"})
    create_safe(db.session, Severity, severity_name='Medium', defaults={'severity_description': "Medium"})
    create_safe(db.session, Severity, severity_name='High', defaults={'severity_description': "High"})
    create_safe(db.session, Severity, severity_name='Critical', defaults={'severity_description': "Critical"})


def create_safe_alert_status():
    """Creates new AlertStatus objects if they do not already exist.

    This function creates new AlertStatus objects with the specified status name
    and status description if they do not already exist in the database.

    """
    # Create new AlertStatus objects for each status
    create_safe(db.session, AlertStatus, status_name='Unspecified', defaults={'status_description': "Unspecified"})
    create_safe(db.session, AlertStatus, status_name='New', defaults={'status_description': "Alert is new and unassigned"})
    create_safe(db.session, AlertStatus, status_name='Assigned',
                defaults={'status_description': "Alert is assigned to a user and pending investigation"})
    create_safe(db.session, AlertStatus, status_name='In progress', defaults={'status_description': "Alert is being investigated"})
    create_safe(db.session, AlertStatus, status_name='Pending', defaults={'status_description': "Alert is in a pending state"})
    create_safe(db.session, AlertStatus, status_name='Closed', defaults={'status_description': "Alert closed, no action taken"})
    create_safe(db.session, AlertStatus, status_name='Merged', defaults={'status_description': "Alert merged into an existing case"})
    create_safe(db.session, AlertStatus, status_name='Escalated', defaults={'status_description': "Alert converted to a new case"})


def create_safe_alert_cluster_status():
    """Seed the AlertClusterStatus lookup. Idempotent — safe to re-run at boot."""
    create_safe(db.session, AlertClusterStatus, status_name='Open',
                defaults={'status_description': 'Alert cluster is open and receiving alerts'})
    create_safe(db.session, AlertClusterStatus, status_name='Investigating',
                defaults={'status_description': 'Alert cluster is being investigated by an analyst'})
    create_safe(db.session, AlertClusterStatus, status_name='Dismissed',
                defaults={'status_description': 'Alert cluster closed with no further action'})
    create_safe(db.session, AlertClusterStatus, status_name='Escalated',
                defaults={'status_description': 'Alert cluster escalated to a case'})


def create_safe_evidence_types():
    """Creates new Evidence Types objects if they do not already exist.

    This function creates new Evidence Types objects with the specified type name
    and type description if they do not already exist in the database.

    """
    # Create new EvidenceType objects for each status
    create_safe(db.session, EvidenceTypes, name='Unspecified', defaults={'description': "Unspecified"})

    create_safe(db.session, EvidenceTypes, name='HDD image - Generic', defaults={'description': "Generic copy of an hard drive"})
    create_safe(db.session, EvidenceTypes, name='HDD image - DD - Other', defaults={'description': "DD copy of an hard drive"})
    create_safe(db.session, EvidenceTypes, name='HDD image - DD - Windows', defaults={'description': "DD copy of an hard drive"})
    create_safe(db.session, EvidenceTypes, name='HDD image - DD - Unix', defaults={'description': "DD copy of an hard drive"})
    create_safe(db.session, EvidenceTypes, name='HDD image - DD - MacOS', defaults={'description': "DD copy of an hard drive"})

    create_safe(db.session, EvidenceTypes, name='HDD image - E01 - Other', defaults={'description': "E01 acquisition of an hard drive"})
    create_safe(db.session, EvidenceTypes, name='HDD image - E01 - Windows', defaults={'description': "E01 acquisition of an hard drive"})
    create_safe(db.session, EvidenceTypes, name='HDD image - E01 - Unix', defaults={'description': "E01 acquisition of an hard drive"})
    create_safe(db.session, EvidenceTypes, name='HDD image - E01 - MacOS', defaults={'description': "E01 acquisition of an hard drive"})

    create_safe(db.session, EvidenceTypes, name='HDD image - AFF4 - Other', defaults={'description': "AFF4 acquisition of an hard drive"})
    create_safe(db.session, EvidenceTypes, name='HDD image - AFF4 - Windows', defaults={'description': "AFF4 acquisition of an hard drive"})
    create_safe(db.session, EvidenceTypes, name='HDD image - AFF4 - Unix', defaults={'description': "AFF4 acquisition of an hard drive"})
    create_safe(db.session, EvidenceTypes, name='HDD image - AFF4 - MacOS', defaults={'description': "AFF4 acquisition of an hard drive"})

    create_safe(db.session, EvidenceTypes, name='SSD image - Generic', defaults={'description': "Generic copy of an solid state drive"})
    create_safe(db.session, EvidenceTypes, name='SSD image - DD - Other', defaults={'description': "DD copy of an solid state drive"})
    create_safe(db.session, EvidenceTypes, name='SSD image - DD - Windows', defaults={'description': "DD copy of an solid state drive"})
    create_safe(db.session, EvidenceTypes, name='SSD image - DD - Unix', defaults={'description': "DD copy of an solid state drive"})
    create_safe(db.session, EvidenceTypes, name='SSD image - DD - MacOS', defaults={'description': "DD copy of an solid state drive"})

    create_safe(db.session, EvidenceTypes, name='SSD image - E01 - Other', defaults={'description': "EO1 copy of a solid state drive"})
    create_safe(db.session, EvidenceTypes, name='SSD image - E01 - Windows', defaults={'description': "EO1 copy of a solid state drive"})
    create_safe(db.session, EvidenceTypes, name='SSD image - E01 - Unix', defaults={'description': "EO1 copy of a solid state drive"})
    create_safe(db.session, EvidenceTypes, name='SSD image - E01 - MacOS', defaults={'description': "EO1 copy of MacOS on a solid state drive"})

    create_safe(db.session, EvidenceTypes, name='SSD image - AFF4 - Other', defaults={'description': "AFF4 copy of an solid state drive"})
    create_safe(db.session, EvidenceTypes, name='SSD image - AFF4 - Windows', defaults={'description': "AFF4 copy of an solid state drive"})
    create_safe(db.session, EvidenceTypes, name='SSD image - AFF4 - Unix', defaults={'description': "AFF4 copy of an solid state drive"})
    create_safe(db.session, EvidenceTypes, name='SSD image - AFF4 - MacOS', defaults={'description': "AFF4 copy of an solid state drive"})

    create_safe(db.session, EvidenceTypes, name='VM image - Generic', defaults={'description': "Generic copy of a VM "})
    create_safe(db.session, EvidenceTypes, name='VM image - Linux Server', defaults={'description': "Copy of a Linux Server VM"})
    create_safe(db.session, EvidenceTypes, name='VM image - Windows Server', defaults={'description': "Copy of a Windows Server VM"})
    create_safe(db.session, EvidenceTypes, name='VM image - Windows Server', defaults={'description': "Copy of a Windows Server VM"})

    create_safe(db.session, EvidenceTypes, name='Phone Image - Android', defaults={'description': "Copy of an Android phone"})
    create_safe(db.session, EvidenceTypes, name='Phone Image - iPhone', defaults={'description': "Copy of an iPhone"})
    create_safe(db.session, EvidenceTypes, name='Phone backup - Android (adb)', defaults={'description': "adb backup of an Android"})
    create_safe(db.session, EvidenceTypes, name='Phone backup - iPhone (iTunes)', defaults={'description': "iTunes backup of an iPhone"})

    create_safe(db.session, EvidenceTypes, name='Tablet Image - Android', defaults={'description': "Copy of an Android tablet"})
    create_safe(db.session, EvidenceTypes, name='Tablet Image - iPad', defaults={'description': "Copy of an iPad tablet"})
    create_safe(db.session, EvidenceTypes, name='Tablet backup - Android (adb)', defaults={'description': "adb backup of an Android tablet"})
    create_safe(db.session, EvidenceTypes, name='Tablet backup - iPad (iTunes)', defaults={'description': "iTunes backup of an iPad"})

    create_safe(db.session, EvidenceTypes, name='Collection - Velociraptor', defaults={'description': "Velociraptor collection"})
    create_safe(db.session, EvidenceTypes, name='Collection - ORC', defaults={'description': "ORC collection"})
    create_safe(db.session, EvidenceTypes, name='Collection - KAPE', defaults={'description': "KAPE collection"})

    create_safe(db.session, EvidenceTypes, name="Memory acquisition - Physical RAM", defaults={'description': "Physical RAM acquisition"})
    create_safe(db.session, EvidenceTypes, name="Memory acquisition - VMEM", defaults={'description': "vmem file"})

    create_safe(db.session, EvidenceTypes, name="Logs - Linux", defaults={'description': "Standard Linux logs"})
    create_safe(db.session, EvidenceTypes, name="Logs - Windows EVTX", defaults={'description': "Standard Windows EVTX logs"})
    create_safe(db.session, EvidenceTypes, name="Logs - Windows EVT", defaults={'description': "Standard Windows EVT logs"})
    create_safe(db.session, EvidenceTypes, name="Logs - MacOS", defaults={'description': "Standard MacOS logs"})
    create_safe(db.session, EvidenceTypes, name="Logs - Generic", defaults={'description': "Generic logs"})
    create_safe(db.session, EvidenceTypes, name="Logs - Firewall", defaults={'description': "Firewall logs"})
    create_safe(db.session, EvidenceTypes, name="Logs - Proxy", defaults={'description': "Proxy logs"})
    create_safe(db.session, EvidenceTypes, name="Logs - DNS", defaults={'description': "DNS logs"})
    create_safe(db.session, EvidenceTypes, name="Logs - Email", defaults={'description': "Email logs"})

    create_safe(db.session, EvidenceTypes, name="Executable - Windows (PE)", defaults={'description': "Generic Windows executable"})
    create_safe(db.session, EvidenceTypes, name="Executable - Linux (ELF)", defaults={'description': "Generic Linux executable"})
    create_safe(db.session, EvidenceTypes, name="Executable - MacOS (Mach-O)", defaults={'description': "Generic MacOS executable"})
    create_safe(db.session, EvidenceTypes, name="Executable - Generic", defaults={'description': "Generic executable"})

    create_safe(db.session, EvidenceTypes, name="Script - Generic", defaults={'description': "Generic script"})

    create_safe(db.session, EvidenceTypes, name="Generic - Data blob", defaults={'description': "Generic blob of data"})


def create_safe_alert_resolution_status():
    """Creates new AlertResolutionStatus objects if they do not already exist.

    This function creates new AlertResolutionStatus objects with the specified resolution_status_name
    and resolution_status_description if they do not already exist in the database.

    """
    create_safe(db.session, AlertResolutionStatus, resolution_status_name='False Positive',
                defaults={'resolution_status_description': "The alert was a false positive"})
    create_safe(db.session, AlertResolutionStatus, resolution_status_name='True Positive With Impact',
                defaults={'resolution_status_description': "The alert was a true positive and had an impact"})
    create_safe(db.session, AlertResolutionStatus, resolution_status_name='True Positive Without Impact',
                defaults={'resolution_status_description': "The alert was a true positive but had no impact"})
    create_safe(db.session, AlertResolutionStatus, resolution_status_name='Not Applicable',
                defaults={'resolution_status_description': "The alert is not applicable"})
    create_safe(db.session, AlertResolutionStatus, resolution_status_name='Unknown',
                defaults={'resolution_status_description': "Unknown resolution status"})
    create_safe(db.session, AlertResolutionStatus, resolution_status_name='Legitimate',
                defaults={'resolution_status_description': "The alert is acceptable and expected"})


def create_safe_case_states():
    """Creates new CaseState objects if they do not already exist.

    This function creates new CaseState objects with the specified state name,
    state description, and protected status if they do not already exist in the database.

    """
    # Create new CaseState objects for each state
    create_safe(db.session, CaseState, state_name='Unspecified', defaults={'state_description': "Unspecified", 'protected': True})
    create_safe(db.session, CaseState, state_name='In progress', defaults={'state_description': "Case is being investigated"})
    create_safe(db.session, CaseState, state_name='Open', defaults={'state_description': "Case is open", 'protected': True})
    create_safe(db.session, CaseState, state_name='Containment', defaults={'state_description': "Containment is in progress"})
    create_safe(db.session, CaseState, state_name='Eradication', defaults={'state_description': "Eradication is in progress"})
    create_safe(db.session, CaseState, state_name='Recovery', defaults={'state_description': "Recovery is in progress"})
    create_safe(db.session, CaseState, state_name='Post-Incident', defaults={'state_description': "Post-incident phase"})
    create_safe(db.session, CaseState, state_name='Reporting', defaults={'state_description': "Reporting is in progress"})
    create_safe(db.session, CaseState, state_name='Closed', defaults={'state_description': "Case is closed", 'protected': True})


def create_safe_review_status():
    """Creates new ReviewStatus objects if they do not already exist.

    This function creates new ReviewStatus objects with the specified status name
    if they do not already exist in the database.
    """
    create_safe(db.session, ReviewStatus, status_name=ReviewStatusList.no_review_required)
    create_safe(db.session, ReviewStatus, status_name=ReviewStatusList.not_reviewed)
    create_safe(db.session, ReviewStatus, status_name=ReviewStatusList.pending_review)
    create_safe(db.session, ReviewStatus, status_name=ReviewStatusList.review_in_progress)
    create_safe(db.session, ReviewStatus, status_name=ReviewStatusList.reviewed)


def create_safe_assets():
    """Creates new AssetsType objects if they do not already exist.

    This function creates new AssetsType objects with the specified asset name,
    asset description, and asset icons if they do not already exist in the database.

    """
    # Create new AssetsType objects for each asset type
    for asse_type in _ASSET_TYPES:
        create_asset_type_if_not_exists(db.session, AssetsType(**asse_type))


def create_safe_client() -> Client:
    """Creates a new Client object if it does not already exist.

    This function creates a new Client object with the specified client name
    and client description if it does not already exist in the database.

    """
    # Create a new Client object if it does not already exist
    try:
        return customers_get_by_name(_INITIAL_CLIENT_NAME)
    except ObjectNotFoundError:
        customer = Client(name=_INITIAL_CLIENT_NAME)
        customers_create(customer)
        return customer


def create_safe_case(user, client, groups):
    """Creates the initial case for the specified client, unless the client already has a case.

    The specified user and groups get full access to the case it creates. The access to an existing
    case is left as it is: an administrator may have revoked it on purpose.

    """
    if cases_get_first_with_customer(client):
        return

    case = Cases(
        name="Initial Demo",
        description="This is a demonstration.",
        soc_id="soc_id_demo",
        user=user,
        client_id=client.client_id
    )

    case_db_save(case)

    db.session.commit()

    for group in groups:
        add_case_access_to_group(group, [case.case_id], CaseAccessLevel.full_access.value)
    add_several_user_effective_access([user.id], case.case_id, CaseAccessLevel.full_access.value)


def create_safe_report_types():
    """Creates new ReportType objects if they do not already exist.

    This function creates new ReportType objects with the specified names if they do not already
    exist in the database.

    """
    create_safe(db.session, ReportType, name="Investigation")
    create_safe(db.session, ReportType, name="Activities")


def create_safe_attributes():
    """Creates new Attribute objects if they do not already exist.

    This function creates new Attribute objects with the specified display name, description,
    object type, and content if they do not already exist in the database.

    """
    create_safe(db.session, CustomAttribute, attribute_for='ioc',
                defaults={'attribute_display_name': 'IOC',
                          'attribute_description': 'Defines default attributes for IOCs', 'attribute_content': {}})
    create_safe(db.session, CustomAttribute, attribute_for='event',
                defaults={'attribute_display_name': 'Events',
                          'attribute_description': 'Defines default attributes for Events', 'attribute_content': {}})
    create_safe(db.session, CustomAttribute, attribute_for='asset',
                defaults={'attribute_display_name': 'Assets',
                          'attribute_description': 'Defines default attributes for Assets', 'attribute_content': {}})
    create_safe(db.session, CustomAttribute, attribute_for='task',
                defaults={'attribute_display_name': 'Tasks',
                          'attribute_description': 'Defines default attributes for Tasks', 'attribute_content': {}})
    create_safe(db.session, CustomAttribute, attribute_for='note',
                defaults={'attribute_display_name': 'Notes',
                          'attribute_description': 'Defines default attributes for Notes', 'attribute_content': {}})
    create_safe(db.session, CustomAttribute, attribute_for='evidence',
                defaults={'attribute_display_name': 'Evidences',
                          'attribute_description': 'Defines default attributes for Evidences', 'attribute_content': {}})
    create_safe(db.session, CustomAttribute, attribute_for='case',
                defaults={'attribute_display_name': 'Cases',
                          'attribute_description': 'Defines default attributes for Cases', 'attribute_content': {}})
    create_safe(db.session, CustomAttribute, attribute_for='client',
                defaults={'attribute_display_name': 'Customers',
                          'attribute_description': 'Defines default attributes for Customers', 'attribute_content': {}})
    create_safe(db.session, CustomAttribute, attribute_for='managed_asset',
                defaults={'attribute_display_name': 'Managed assets',
                          'attribute_description': 'Defines default attributes for the asset registry',
                          'attribute_content': {}})


def create_safe_ioctypes():
    for ioc_type in _IOC_TYPES:
        create_safe(db.session, IocType, type_name=ioc_type['type_name'], defaults={'type_description': ioc_type['type_description']})


def create_safe_os_types():
    create_safe(db.session, OsType, type_name="Windows")
    create_safe(db.session, OsType, type_name="Linux")
    create_safe(db.session, OsType, type_name="AIX")
    create_safe(db.session, OsType, type_name="MacOS")
    create_safe(db.session, OsType, type_name="Apple iOS")
    create_safe(db.session, OsType, type_name="Cisco iOS")
    create_safe(db.session, OsType, type_name="Android")


def create_safe_tlp():
    create_safe(db.session, Tlp, tlp_name="red", defaults={'tlp_bscolor': "danger"})
    create_safe(db.session, Tlp, tlp_name="amber", defaults={'tlp_bscolor': "warning"})
    create_safe(db.session, Tlp, tlp_name="green", defaults={'tlp_bscolor': "success"})
    create_safe(db.session, Tlp, tlp_name="clear", defaults={'tlp_bscolor': "black"})
    create_safe(db.session, Tlp, tlp_name="amber+strict", defaults={'tlp_bscolor': "warning"})


def create_safe_server_settings(is_mfa_enabled):
    if not ServerSettings.query.count():
        create_safe(db.session, ServerSettings,
                    http_proxy="", https_proxy="", no_proxy="", prevent_post_mod_repush=False,
                    prevent_post_objects_repush=False,
                    password_policy_min_length="12", password_policy_upper_case=True,
                    password_policy_lower_case=True, password_policy_digit=True,
                    password_policy_special_chars="", enforce_mfa=is_mfa_enabled)


def create_safe_default_organisation():
    try:
        return organisations_get(_DEFAULT_ORGANISATION_NAME)
    except ObjectNotFoundError:
        return organisations_create(_DEFAULT_ORGANISATION_NAME, 'Default Organisation')


def create_safe_group(name, description, auto_follow, auto_follow_access_level, permissions):
    # Returns (group, created). `created=False` means the group was
    # already in the database — callers use that signal to avoid
    # overwriting admin-edited attributes on subsequent worker boots.
    try:
        return groups_get_by_name(name), False
    except ObjectNotFoundError:
        group = Group(group_name=name, group_description=description,
                      group_auto_follow=auto_follow, group_auto_follow_access_level=auto_follow_access_level,
                      group_permissions=permissions)
        return groups_create(group), True


def create_safe_auth_model():
    """Ensure the default org + built-in Administrators/Analysts groups exist.

    Historically this function also *re-synced* the built-in groups'
    permissions and auto-follow attributes on every boot. That silently
    clobbered any changes an admin had made through the UI: PATCH the
    Analysts permissions → 200 → next worker restart → post_init runs
    → the row snaps back to `ac_get_mask_analyst()`. From now on we
    only seed the defaults when the group is *first* created;
    subsequent boots leave admin-edited attributes alone.
    """
    def_org = create_safe_default_organisation()

    gadm, gadm_created = create_safe_group(
        'Administrators', 'Administrators', True,
        CaseAccessLevel.full_access.value, ac_get_mask_full_permissions())

    ganalysts, ganalysts_created = create_safe_group(
        'Analysts', 'Standard Analysts', False,
        CaseAccessLevel.full_access.value, ac_get_mask_analyst())

    # Only enforce defaults on the very first boot after the row was
    # created. The `_created` branches are effectively no-ops in that
    # case (the constructor already set every attribute) but we leave
    # them explicit so a future change to the default mask still
    # propagates onto a freshly-created group without a second
    # migration.
    if gadm_created:
        gadm.group_permissions = ac_get_mask_full_permissions()
        gadm.group_auto_follow_access_level = CaseAccessLevel.full_access.value
        gadm.group_auto_follow = True

    if ganalysts_created:
        ganalysts.group_permissions = ac_get_mask_analyst()
        ganalysts.group_auto_follow = False
        ganalysts.group_auto_follow_access_level = CaseAccessLevel.full_access.value

    if gadm_created or ganalysts_created:
        db.session.commit()

    return def_org, gadm, ganalysts


class PostInit:

    def __init__(self, app):
        self._app = app
        self._configuration = app.config
        self._logger = app.logger

    def _create_safe_classifications(self):
        """Creates new CaseClassification objects if they do not already exist.

        This function reads the MISP classification taxonomy from a JSON file and creates
        new CaseClassification objects with the specified name, name_expanded, and description
        if they do not already exist in the database.

        """
        # Read the MISP classification taxonomy from a JSON file
        self._logger.info("Reading MISP classification taxonomy from resources/misp.classification.taxonomy.json")
        with open(Path(__file__).parent / 'resources' / 'misp.classification.taxonomy.json') as data_file:
            data = json.load(data_file)
            # Iterate over each classification in the taxonomy
            for c in data.get('values'):
                predicate = c.get('predicate')
                entries = c.get('entry')
                # Iterate over each entry in the classification
                for entry in entries:
                    # Create a new CaseClassification object with the specified name, name_expanded, and description
                    create_safe(db.session, CaseClassification,
                                name=f"{predicate}:{entry.get('value')}",
                                defaults={'name_expanded': f"{predicate.title()}: {entry.get('expanded')}",
                                          'description': entry['description']})

    def _create_safe_admin(self, def_org, gadm, admin_username, admin_email, admin_password, api_key):
        """Creates a new admin user if one does not already exist.

        This function creates a new admin user with the specified username, email, and password
        if one does not already exist in the database. An existing user is left as it is: the
        IRIS_ADM_* settings only seed the account, its email is then the administrators' to change.

        """
        # Get admin username and email from app config
        if admin_username is None:
            admin_username = 'administrator'

        if admin_email is None:
            admin_email = 'administrator@localhost'

        # Check if admin user already exists
        user = User.query.filter(or_(
            User.user == admin_username,
            User.email == admin_email
        )).first()
        password = None

        if not user:
            # Generate a new password if one was not provided in the app config
            password = admin_password
            if password is None:
                password = ''.join(random.choices(string.printable[:-6], k=16))

            self._logger.info(f'Creating first admin user with username "{admin_username}"')

            # Create new User object for admin user
            user = User(
                user=admin_username,
                name=admin_username,
                email=admin_email,
                password=bc.generate_password_hash(password.encode('utf8')).decode('utf8'),
                active=True
            )

            # Generate a new API key if one was not provided in the app config
            if api_key is None:
                api_key = secrets.token_urlsafe(nbytes=64)

            user.api_key = api_key
            db.session.add(user)

            db.session.commit()

            # Add admin user to admin group and default organisation
            add_user_to_group(user_id=user.id, group_id=gadm.group_id)
            add_user_to_organisation(user_id=user.id, org_id=def_org.org_id)

            self._logger.warning(f">>> Administrator password: {password}")

            db.session.commit()

        elif not os.environ.get('IRIS_ADM_PASSWORD'):
            # Prevent leak of user set password in logs
            self._logger.warning(">>> Administrator already exists")

        return user, password

    def _create_initial_accounts_and_data(self):
        """Creates the default organisation and groups, the administrator, and the initial customer
        and case, on the first boot only.

        Any user in the database means the first boot is done. From then on these belong to the
        administrators: a revoked case access, a renamed customer or group, an edited email or a
        deleted administrator must survive a restart, instead of being reverted or recreated
        from the IRIS_ADM_* settings.

        Returns the administrator and its generated password, both None when nothing was created.
        """
        if User.query.first() is not None:
            self._logger.info('Users already exist, skipping the initial accounts and data')
            return None, None

        self._logger.info("Creating initial authorisation model")
        def_org, gadm, ganalysts = create_safe_auth_model()

        self._logger.info("Creating first administrative user")
        admin, pwd = self._create_safe_admin(def_org, gadm,
                                             self._configuration.get('IRIS_ADM_USERNAME'),
                                             self._configuration.get('IRIS_ADM_EMAIL'),
                                             self._configuration.get('IRIS_ADM_PASSWORD'),
                                             self._configuration.get('IRIS_ADM_API_KEY'))

        self._logger.info('Creating initial customer')
        client = create_safe_client()

        self._logger.info('Creating initial case')
        create_safe_case(admin, client, [gadm, ganalysts])

        return admin, pwd

    def _register_modules_pipelines(self):
        modules = IrisModule.query.with_entities(
            IrisModule.module_name,
            IrisModule.module_config
        ).filter(
            IrisModule.has_pipeline == True
        ).all()

        for module in modules:
            module = module[0]
            inst, _ = instantiate_module_from_name(module)
            if not inst:
                continue

            inst.internal_configure(celery_decorator=celery.task,
                                    evidence_storage=None,
                                    mod_web_config=module[1])
            status = inst.get_tasks_for_registration()
            if status.is_failure():
                self._logger.warning(f'Failed getting tasks for module {module}')
                continue

            tasks = status.get_data()
            for task in tasks:
                celery.register_task(task)

    def _register_default_modules(self):
        modules = ['iris_vt_module', 'iris_misp_module', 'iris_check_module',
                   'iris_webhooks_module', 'iris_intelowl_module']

        for module_name in modules:
            class_, _ = instantiate_module_from_name(module_name)
            is_ready, logs = check_module_health(class_)

            if not is_ready:
                errors = ','.join(logs)
                self._logger.info(f'Attempted to initiate {module_name}. Got {errors}')
                return

            module, logs = register_module(module_name)
            if module is None:
                self._logger.info(f'Attempted to add {module_name}. Got {logs}')

            else:
                iris_module_disable_by_id(module.id)
                self._logger.info(f'Successfully registered {module_name}')

    def _custom_assets_symlinks(self):
        try:

            source_paths = glob.glob(os.path.join(self._configuration['ASSET_STORE_PATH'], "*"))

            for store_fullpath in source_paths:

                filename = store_fullpath.split(os.path.sep)[-1]
                # Same location as the upload, which is what Flask serves as /static
                show_fullpath = os.path.join(self._configuration['APP_PATH'],
                                             self._configuration['ASSET_SHOW_PATH'].strip(os.path.sep), filename)
                os.makedirs(os.path.dirname(show_fullpath), exist_ok=True)
                if not os.path.islink(show_fullpath):
                    os.symlink(store_fullpath, show_fullpath)
                    self._logger.info(f"Created assets img symlink {store_fullpath} -> {show_fullpath}")

        except Exception as e:
            self._logger.error(f"Error: {e}")

    def _create_directories(self):
        self._logger.info('Attempting to create data directories')

        for d in ['UPLOADED_PATH', 'TEMPLATES_PATH', 'BACKUP_PATH', 'ASSET_STORE_PATH', 'DATASTORE_PATH']:
            try:
                self._logger.info(f'Creating directory {d}')
                os.makedirs(self._configuration.get(d), exist_ok=True)
            except OSError as e:
                self._logger.error(f'Failed to create directory {self._configuration.get(d)}: {e}')

    def run(self):
        # Log the IRIS version and post-initiation steps
        self._logger.info(f'IRIS {self._configuration.get("IRIS_VERSION")}')
        self._logger.info("Running post initiation steps")

        if os.getenv("IRIS_WORKER") is None:
            self._create_directories()

            # Attempt to connect to the database with retries
            self._logger.info("Attempting to connect to the database...")
            db_host = self._configuration.get('PG_SERVER')
            db_port = int(self._configuration.get('PG_PORT'))
            retry_count = int(self._configuration.get('DB_RETRY_COUNT'))
            retry_delay = int(self._configuration.get('DB_RETRY_DELAY'))
            for i in range(retry_count):
                self._logger.info("Connecting to database, attempt " + str(i + 1) + "/" + str(retry_count))
                conn = connect_to_database(db_host, db_port)
                if conn:
                    break
                self._logger.info("Retrying in " + str(retry_delay) + "seconds...")
                time.sleep(retry_delay)
            # If the connection is still not established, exit the script
            if not conn:
                self._logger.info("Failed to connect to database after " + str(retry_count) + " attempts.")
                exit(1)

            # Setup database before everything
            with self._app.app_context():
                self._logger.info('Creating all Iris tables')
                db.create_all(bind_key=None)
                db.session.commit()

                self._logger.info("Creating Celery metatasks tables")
                create_safe_db(self._configuration['SQALCHEMY_PIGGER_URI'] + 'iris_tasks')
                db.create_all(bind_key="iris_tasks")
                db.session.commit()

                self._logger.info('Running DB migration')

                alembic_cfg = Config(file_='app/alembic.ini')
                alembic_cfg.set_main_option('sqlalchemy.url', self._configuration['SQLALCHEMY_DATABASE_URI'])
                command.upgrade(alembic_cfg, 'head')

                # Create base server settings if they don't exist
                srv_settings = ServerSettings.query.first()
                if srv_settings is None:
                    self._logger.info('Creating base server settings')
                    create_safe_server_settings(self._configuration.get('MFA_ENABLED', False))
                    srv_settings = ServerSettings.query.first()

                prevent_objects = srv_settings.prevent_post_objects_repush

                # Create base languages, OS types, IOC types, attributes, report types, TLP, event categories, assets,
                # analysis status, case classification, task status, severities, alert status, case states, and hooks
                self._logger.info("Creating base languages")
                create_safe_languages()

                self._logger.info("Creating base os types")
                create_safe_os_types()

                if not prevent_objects:
                    self._logger.info("Creating base IOC types")
                    create_safe_ioctypes()

                self._logger.info("Creating base attributes")
                create_safe_attributes()

                self._logger.info("Creating base report types")
                create_safe_report_types()

                self._logger.info("Creating base TLP")
                create_safe_tlp()

                self._logger.info("Creating base events categories")
                create_safe_events_cats()

                if not prevent_objects:
                    self._logger.info("Creating base assets")
                    create_safe_assets()

                self._logger.info("Creating base analysis status")
                create_safe_analysis_status()

                if not prevent_objects:
                    self._logger.info("Creating base case classification")
                    self._create_safe_classifications()

                self._logger.info("Creating base tasks status")
                create_safe_task_status()

                self._logger.info("Creating base severities")
                create_safe_severities()

                self._logger.info("Creating base alert status")
                create_safe_alert_status()

                self._logger.info("Creating base alert cluster status")
                create_safe_alert_cluster_status()

                self._logger.info("Creating base evidence types")
                create_safe_evidence_types()

                self._logger.info("Creating base alert resolution status")
                create_safe_alert_resolution_status()

                if not prevent_objects:
                    self._logger.info("Creating base case states")
                    create_safe_case_states()

                self._logger.info("Creating base review status")
                create_safe_review_status()

                self._logger.info("Creating base hooks")
                create_safe_hooks()

                # Seed the admin-default notification settings. Idempotent
                # so operator toggles from a prior boot survive.
                self._logger.info("Seeding notification admin defaults")
                from app.iris_engine.notifications.service import seed_admin_defaults
                seed_admin_defaults()

                # Import the mail engine so its Celery tasks (outbound
                # send + inbound poll) and the beat-schedule connect
                # handler register. The connect handler is idempotent
                # — if IMAP is disabled the task itself short-circuits
                # each tick. Import for side-effects.
                self._logger.info("Registering mail Celery tasks + beat schedule")
                import app.iris_engine.mail  # noqa: F401,RUF100

                # Register the cluster-rules evaluator so the Celery worker
                # discovers it at boot. Import for side-effects only.
                self._logger.info("Registering cluster-rules Celery tasks")
                import app.iris_engine.cluster_rules  # noqa: F401  side-effects only

                admin, pwd = self._create_initial_accounts_and_data()

                if not srv_settings.prevent_post_mod_repush:
                    self._logger.info("Registering default modules")
                    self._register_default_modules()

                # Setup symlinks for custom_assets
                self._logger.info('Creating symlinks for custom asset icons')
                self._custom_assets_symlinks()

                # If demo mode is enabled, create demo users and cases
                if self._configuration.get('DEMO_MODE_ENABLED') == 'True':
                    self._logger.warning("============================")
                    self._logger.warning("|  THIS IS DEMO INSTANCE   |")
                    self._logger.warning("| DO NOT USE IN PRODUCTION |")
                    self._logger.warning("============================")
                    # The demo data is reseeded on every boot, so the groups are looked up (or
                    # recreated) here rather than only on the first boot.
                    def_org, gadm, ganalysts = create_safe_auth_model()
                    users_data = create_demo_users(def_org, gadm, ganalysts,
                                                   int(self._configuration.get('DEMO_USERS_COUNT', 10)),
                                                   self._configuration.get('DEMO_USERS_SEED'),
                                                   int(self._configuration.get('DEMO_ADM_COUNT', 4)),
                                                   self._configuration.get('DEMO_ADM_SEED'))

                    create_demo_cases(users_data=users_data,
                                      cases_count=int(self._configuration.get('DEMO_CASES_COUNT', 20)),
                                      clients_count=int(self._configuration.get('DEMO_CLIENTS_COUNT', 4)))

                # Log completion message
                self._logger.info("Post-init steps completed")
                self._logger.warning("===============================")
                self._logger.warning(f"| IRIS IS READY on port  {os.getenv('INTERFACE_HTTPS_PORT')} |")
                self._logger.warning("===============================")

                # If an administrative user was created, log their credentials
                if pwd is not None:
                    self._logger.info(f'You can now login with user {admin.user} and password >>> {pwd} <<< '
                                      f'on {os.getenv("INTERFACE_HTTPS_PORT")}')
