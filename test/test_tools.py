# SPDX-FileCopyrightText: 2026 Linutronix GmbH
#
# SPDX-License-Identifier: 0BSD

from opensighub.tools import OpenSSL
from opensighub.util import Subject


def test_openssl_encode_subject_escapes():
    subject = Subject(organization="a\\", common_name="b/c")
    assert OpenSSL._encode_subject(subject) == r"/O=a\\/CN=b\/c"
