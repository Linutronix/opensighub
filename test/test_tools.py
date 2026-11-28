# SPDX-FileCopyrightText: 2026 Linutronix GmbH
#
# SPDX-License-Identifier: 0BSD

from opensighub.tools import OpenSSL, P11Kit
from opensighub.util import Pkcs11Object, Pkcs11Uri, Subject


def test_openssl_encode_subject_escapes():
    subject = Subject(organization="a\\", common_name="b/c")
    assert OpenSSL._encode_subject(subject) == r"/O=a\\/CN=b\/c"


def test_p11kit_decode_objects():
    listing = """Object: #0
    uri: pkcs11:token=t;id=%01;object=k;type=private
    class: private-key
    key-type: rsa
    label: k
    id: 01
Object: #1
    uri: pkcs11:token=t;id=%01;object=k;type=cert
    class: certificate
    certificate-type: x-509
    label: k
    id: 01
Object: #2
    uri: pkcs11:token=t;object=d;type=data
    class: data
Object: #3
    class: domain-parameters
    key-type: dh
    label: p
"""
    private = Pkcs11Uri.try_parse("pkcs11:token=t;id=%01;object=k;type=private")
    cert = Pkcs11Uri.try_parse("pkcs11:token=t;id=%01;object=k;type=cert")
    data = Pkcs11Uri.try_parse("pkcs11:token=t;object=d;type=data")
    assert P11Kit._decode_objects(listing) == [
        Pkcs11Object(private, label="k", id="01", key_type="rsa"),
        Pkcs11Object(cert, label="k", id="01"),
        Pkcs11Object(data),
    ]
