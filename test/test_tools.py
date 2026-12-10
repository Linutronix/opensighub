# SPDX-FileCopyrightText: 2026 Linutronix GmbH
#
# SPDX-License-Identifier: 0BSD

import re
import subprocess

import pytest

from opensighub.tools import OpenSSL, P11Kit
from opensighub.util import (
    KeyProperties,
    KeyType,
    MlDsaParameterSet,
    OpensighubError,
    Pkcs11Object,
    Pkcs11Uri,
    Subject,
)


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


def test_openssl_gets_pin_value_and_errors_mask_it(subprocess_fake_run):
    subprocess_fake_run.return_value = subprocess.CompletedProcess([], 1, b"", b"")
    uri = Pkcs11Uri.try_parse("pkcs11:token=t;object=k?pin-value=1234")
    with pytest.raises(OpensighubError) as e:
        OpenSSL.pubkey_hash(uri)
    assert (
        "pkcs11:token=t;object=k;type=public?pin-value=1234"
        in subprocess_fake_run.call_args.args[0]
    )
    assert str(e.value) == (
        "Failed to read public key for 'pkcs11:token=t;object=k;type=public?pin-value=***': "
        "exit code 1"
    )


def test_openssl_error_redacts_pin_from_stderr(subprocess_fake_run):
    stderr = b"Could not open store pkcs11:token=t;object=k;type=public?pin-value=1234"
    subprocess_fake_run.return_value = subprocess.CompletedProcess([], 1, b"", stderr)
    uri = Pkcs11Uri.try_parse("pkcs11:token=t;object=k?pin-value=1234")
    with pytest.raises(OpensighubError) as e:
        OpenSSL.pubkey_hash(uri)
    assert "1234" not in str(e.value)
    assert "pin-value=***" in str(e.value)


def test_p11_kit_ensure_features(fake_p11_kit):
    fake_p11_kit("usage: p11-kit generate-keypair {--bits=<n>|--parameter-set=<set>}")
    P11Kit.ensure_features([P11Kit.Feature.PARAMETER_SET])


def test_p11_kit_ensure_features_raises(fake_p11_kit):
    fake_p11_kit("usage: p11-kit generate-keypair {--bits=<n>|--curve=<name>}")
    with pytest.raises(
        OpensighubError,
        match=re.escape(
            "p11-kit does not support parameter set for the key generation (--parameter-set)"
        ),
    ):
        P11Kit.ensure_features([P11Kit.Feature.PARAMETER_SET])


@pytest.mark.parametrize(
    ("properties", "args"),
    [
        (KeyProperties(bits=2048), ["--type", "rsa", "--bits", "2048"]),
        (
            KeyProperties(KeyType.ECDSA, curve="secp256r1"),
            ["--type", "ecdsa", "--curve", "secp256r1"],
        ),
        (
            KeyProperties(KeyType.ML_DSA, parameter_set=MlDsaParameterSet.ML_DSA_44),
            ["--type", "ml-dsa", "--parameter-set", "44"],
        ),
        (
            KeyProperties(KeyType.ML_DSA, parameter_set=MlDsaParameterSet.ML_DSA_65),
            ["--type", "ml-dsa", "--parameter-set", "65"],
        ),
        (
            KeyProperties(KeyType.ML_DSA, parameter_set=MlDsaParameterSet.ML_DSA_87),
            ["--type", "ml-dsa", "--parameter-set", "87"],
        ),
    ],
)
def test_p11_kit_encode_key_properties(properties, args):
    assert P11Kit._encode_key_properties(properties) == args
