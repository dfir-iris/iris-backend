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

"""Regression tests for the queues the worker declares on RabbitMQ.

RabbitMQ 4.3+ rejects queues that are neither durable nor exclusive.
Until Celery 5.7 that is how the remote control and event queues were
declared, so the worker could not consume against the upgraded broker.
"""

from unittest import TestCase

from celery import Celery

from app.configuration import CeleryConfig


class TestCeleryBrokerQueues(TestCase):

    def setUp(self):
        self.app = Celery('iris_test', config_source=CeleryConfig)
        self.app.conf.broker_url = 'memory://'

    def test_remote_control_queue_is_exclusive(self):
        queue = self.app.control.mailbox.get_queue('celery@iris-worker')

        self.assertTrue(queue.exclusive)
        self.assertFalse(queue.durable)

    def test_event_queue_is_exclusive(self):
        with self.app.connection_for_read() as connection:
            receiver = self.app.events.Receiver(connection, handlers={})

            self.assertTrue(receiver.queue.exclusive)
            self.assertFalse(receiver.queue.durable)
