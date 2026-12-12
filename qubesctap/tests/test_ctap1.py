# coding=utf-8
#
# The Qubes OS Project, https://www.qubes-os.org
#
# Copyright (C) 2026  Macéo Doumène
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301,
# USA.
from unittest.mock import Mock

import pytest

from qubesctap.ctap1 import Authenticate, U2F_AUTH
from qubesctap.tests.conftest import get_request_bytes

# user presence, counter, then the signature bytes
SIGNATURE_DATA = b'\x01\x00\x00\x00\x2a' + b'\x30' * 70


def authenticate_with_p1(p1):
    """The Authenticate request of conftest, with another control byte"""
    untrusted_data = bytearray(get_request_bytes("Authenticate"))
    untrusted_data[2] = p1
    return Authenticate.from_bytes(bytes(untrusted_data))


@pytest.mark.parametrize("p1, sent_p1", (
    (U2F_AUTH.CHECK_ONLY, U2F_AUTH.CHECK_ONLY),
    (U2F_AUTH.ENFORCE, U2F_AUTH.ENFORCE),
    (U2F_AUTH.NO_ENFORCE, U2F_AUTH.ENFORCE),
))
def test_authenticate_execute_control_byte(p1, sent_p1):
    """Check-only reaches the token as check-only, so that it can answer
    "bad key handle" for a key handle it did not issue; anything else is
    sent as enforce-user-presence-and-sign, never as dont-enforce."""
    request = authenticate_with_p1(p1)
    assert request.p1 == p1

    ctap = Mock()
    ctap.send_apdu.return_value = SIGNATURE_DATA
    request.execute(ctap)

    ctap.send_apdu.assert_called_once()
    assert ctap.send_apdu.call_args.kwargs["p1"] == sent_p1
    assert ctap.send_apdu.call_args.kwargs["data"] == request.request_data
