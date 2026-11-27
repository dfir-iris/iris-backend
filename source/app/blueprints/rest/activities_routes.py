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

from flask import Blueprint

from app.datamgmt.activities.activities_db import get_all_users_activities
from app.datamgmt.activities.activities_db import get_users_activities
from app.datamgmt.manage.manage_cases_db import user_list_cases_view
from app.models.authorization import Permissions
from app.blueprints.access_controls import ac_api_requires
from app.blueprints.access_controls import ac_current_user_has_permission
from app.blueprints.iris_user import iris_current_user
from app.blueprints.responses import response_success
from app.blueprints.rest.endpoints import endpoint_deprecated

activities_rest_blueprint = Blueprint('activities_rest', __name__)


@activities_rest_blueprint.get('/activities/list')
@endpoint_deprecated('GET', '/api/v2/activities')
@ac_api_requires(Permissions.activities_read, Permissions.all_activities_read)
def list_activities():
    # Get User activities from database

    if ac_current_user_has_permission(Permissions.all_activities_read):
        user_activities = get_users_activities()
    else:
        user_id = iris_current_user.id
        user_activities = get_users_activities(user_id, user_list_cases_view(user_id))

    data = [row._asdict() for row in user_activities]
    data = sorted(data, key=lambda i: i['activity_date'], reverse=True)

    return response_success("", data=data)


@activities_rest_blueprint.route('/activities/list-all', methods=['GET'])
@endpoint_deprecated('GET', '/api/v2/activities')
@ac_api_requires(Permissions.all_activities_read)
def list_all_activities():
    # Get User activities from database

    user_activities = get_all_users_activities()

    data = [row._asdict() for row in user_activities]
    data = sorted(data, key=lambda i: i['activity_date'], reverse=True)

    return response_success("", data=data)
