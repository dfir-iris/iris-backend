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

import datetime
from functools import reduce

from sqlalchemy import and_
from sqlalchemy.dialects.postgresql import insert as pg_insert
from flask_sqlalchemy.pagination import Pagination

from app.db import db
from app.logger import logger
from app.models.models import Tags
from app.datamgmt.conversions import convert_sort_direction
from app.models.pagination_parameters import PaginationParameters


def get_filtered_tags(tag_title, tag_namespace, pagination_parameters: PaginationParameters) -> Pagination:

    conditions = []
    if tag_title:
        conditions.append(Tags.tag_title.ilike(f'%{tag_title}%'))

    if tag_namespace:
        conditions.append(Tags.tag_namespace.ilike(f'%{tag_namespace}%'))

    if len(conditions) > 1:
        conditions = [reduce(and_, conditions)]

    data = Tags.query.filter(*conditions)

    sort_by = pagination_parameters.get_order_by()
    if sort_by is not None:
        order_func = convert_sort_direction(pagination_parameters.get_direction())

        if sort_by == 'name':
            data = data.order_by(order_func(Tags.tag_title))
        elif sort_by == 'namespace':
            data = data.order_by(order_func(Tags.tag_namespace))
        else:
            data = data.order_by(order_func(Tags.tag_title))

    # See the note on paginate() in datamgmt/filtering.py. Tag titles and
    # namespaces are both non-unique, and neither is applied when `sort_by` is
    # absent, so `id` is appended to keep the page boundaries stable.
    data = data.order_by(convert_sort_direction(pagination_parameters.get_direction())(Tags.id))

    try:

        filtered_tags = data.paginate(page=pagination_parameters.get_page(), per_page=pagination_parameters.get_per_page())

    except Exception as e:
        logger.exception(f"Failed to get filtered tags: {e}")
        raise e

    return filtered_tags


def register_db_tags_from_string(tags_value):
    """Index a comma-separated tag string into the global `tags` table.

    The owning row's own `tags` column stays the source of truth; this
    table is only the suggestion index behind tag autocomplete. A write
    that succeeded must not be undone because indexing it failed, so
    every title is attempted independently and failures are logged
    rather than raised.

    Callers must invoke this *after* their own commit: `Tags.save()`
    commits, which would otherwise flush their still-open transaction.

    :param tags_value: Comma-separated tag titles, or None
    :return: The list of tag titles registered
    """
    if not tags_value:
        return []

    titles = []
    for part in tags_value.split(','):
        title = part.strip()
        if title and title not in titles:
            titles.append(title)

    registered = []
    for title in titles:
        try:
            # `Tags.save()` is get-or-create — a title that already exists
            # returns the existing row instead of tripping the unique
            # constraint.
            Tags(tag_title=title).save()
            registered.append(title)
        except Exception:
            db.session.rollback()
            logger.exception(f'Failed to register tag "{title}"')

    return registered


def add_db_tag(tag_title, tag_namespace=None):
    """
    Adds a tag to the database, unless a tag with that title exists.

    :param tag_title: Tag title
    :param tag_namespace: Tag namespace
    :return: The tag
    """

    try:
        # Only add the tag if it doesn't already exist
        existing_tag = Tags.query.filter_by(tag_title=tag_title).first()
        if existing_tag:
            return existing_tag

        # Concurrent requests bringing the same new tag all miss the lookup
        # above. The insert leaves the title to whichever lands first
        # instead of failing the others on the unique constraint (#1173).
        db.session.execute(
            pg_insert(Tags.__table__).values(
                tag_title=tag_title,
                tag_namespace=tag_namespace,
                tag_creation_date=datetime.datetime.now(),
            ).on_conflict_do_nothing(index_elements=['tag_title'])
        )
        db.session.commit()

    except Exception as e:
        logger.exception(f"Failed to add tag: {e}")
        raise e

    return Tags.query.filter_by(tag_title=tag_title).first()
