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

from celery import Celery
from iris_interface.IrisInterfaceStatus import IIStatus
from kombu.utils.json import dumps
from kombu.utils.json import loads
from kombu.utils.json import register_type

from app.configuration import CeleryConfig

_IISTATUS_JSON_MARKER = 'iris_iistatus'


def _is_json_encodable(value):
    try:
        dumps(value)
    except (TypeError, ValueError):
        return False
    return True


def _iistatus_to_json(status):
    """Module hooks, pipelines and the updater return an ``IIStatus``.

    Since Celery 5.7 the database backend writes results with
    ``result_serializer`` (json) instead of pickling them, and json has
    no idea what an ``IIStatus`` is: without this every such task would
    be stored as a FAILURE carrying an ``EncodeError``. ``data`` is kept
    only when json can carry it — the bundled modules put merged
    SQLAlchemy objects in there, and nothing reads them back off a task
    result.
    """
    return {
        'code': status.code,
        'message': str(status.message),
        'data': status.data if _is_json_encodable(status.data) else None,
        'logs': [entry if _is_json_encodable(entry) else str(entry) for entry in status.logs],
    }


def _iistatus_from_json(value):
    return IIStatus(code=value['code'], message=value['message'], data=value['data'], logs=value['logs'])


register_type(IIStatus, _IISTATUS_JSON_MARKER, _iistatus_to_json, _iistatus_from_json)


def celery_result_loads(blob):
    """Decode a json ``celery_taskmeta.result`` blob, ``IIStatus`` included.

    Only builds plain json values and the types kombu registers (dates,
    decimals, uuids, ``IIStatus``), so it is safe on untrusted bytes.
    """
    return loads(blob)


def make_celery(name):
    return Celery(
        name,
        config_source=CeleryConfig
    )


def set_celery_flask_context(celery: Celery, app):
    class ContextTask(celery.Task):
        def __call__(self, *args, **kwargs):
            with app.app_context():
                return self.run(*args, **kwargs)

    celery.Task = ContextTask
