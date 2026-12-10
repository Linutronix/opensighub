# SPDX-FileCopyrightText: 2026 Linutronix GmbH
#
# SPDX-License-Identifier: 0BSD

import re
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from opensighub.secret import SecretList, SecretStr
from opensighub.tools import P11Kit
from opensighub.util import (
    BasicConstraints,
    KeyProperties,
    KeyType,
    OpensighubError,
    Pkcs11Object,
    Pkcs11ObjectType,
    Pkcs11Uri,
    Pkcs11UriQattr,
    run_tool,
    x509_key_type,
    x509_load,
)


def test_pkcs11uri_parse():
    p = Pkcs11Uri.try_parse(
        "pkcs11:token=MyHSM;object=habCA1?pin-source=/run/password.txt&module-name=libpkcs11.so"
    )
    assert p.token == "MyHSM"
    assert p.object == "habCA1"
    assert p.qattr.pin_source == "/run/password.txt"
    assert p.qattr.module_name == "libpkcs11.so"


@pytest.mark.parametrize(
    "uri",
    [
        "pkcs11:",
        "PKCS11:token=a",
        "pkcs11:token=",
        "pkcs11:object=a=b",
        "pkcs11:object=a&b",
        "pkcs11:serial=bddd8ca79d7bda1a;type=private;id=%02?pin-value=123456",
        "pkcs11:id=%aB%02",
        "pkcs11:token=a?pin-value=x/y?z|w",
        "pkcs11:token=a?",
        "pkcs11:slot-id=12;library-version=1.7",
        "pkcs11:type=secret-key",
    ],
)
def test_pkcs11uri_parse_valid(uri):
    Pkcs11Uri.try_parse(uri)


@pytest.mark.parametrize(
    "uri",
    [
        "invalid:foo",
        "pkcs11",
        "pkcs11:token=My|HSM",
        "pkcs11:object=a/b",
        "pkcs11:object=a b",
        "pkcs11:id=%0g",
        "pkcs11:id=%2",
        "pkcs11:token=t?pin-value=%0g",
        "pkcs11:invalid=foo",
        "pkcs11:token=a;x-foo=b",
        "pkcs11:slot_id=1",
        "pkcs11:token",
        "pkcs11:token=a;",
        "pkcs11:;token=a",
        "pkcs11:token=a;token=b",
        "pkcs11:token=a?pin-value=1&pin-value=2",
        "pkcs11:token=a?pin-value=1&",
        "pkcs11:token=a?object=b",
        "pkcs11:pin-value=1",
        "pkcs11:object=a#b",
        "pkcs11:type=foo",
        "pkcs11:slot-id=x",
        "pkcs11:library-version=1.",
        "pkcs11:object=%FF",
    ],
)
def test_pkcs11uri_parse_invalid(uri):
    with pytest.raises(ValueError):
        Pkcs11Uri.try_parse(uri)


@pytest.mark.parametrize(
    "uri",
    [
        "pkcs11:serial=bddd8ca79d7bda1a;type=private;id=%02?pin-value=123456",
        "pkcs11:object=my%20key?pin-value=a+b",
        "pkcs11:token=?pin-value=",
        "pkcs11:token=a;id=%FE%E5%00;slot-id=3",
        "pkcs11:object=a%3Bb%2Fc?pin-value=x%26y%23z",
    ],
)
def test_pkcs11uri_roundtrip(uri):
    assert Pkcs11Uri.try_parse(uri).secret_str().unsafe == uri


def test_pkcs11uri_parse_decodes():
    p = Pkcs11Uri.try_parse("pkcs11:object=my%20key;id=%FE%02;slot-id=7?pin-value=a%20b")
    assert p.object == "my key"
    assert p.id == b"\xfe\x02"
    assert p.slot_id == 7
    assert p.qattr.pin_value.unsafe == "a b"


def test_pkcs11uri_unparse_encodes():
    p = Pkcs11Uri(
        object="a;b/c ä",
        id=b"\x00\xff",
        slot_id=3,
        qattr=Pkcs11UriQattr(pin_source="/my dir/pin", pin_value=SecretStr("x&y#z", masked="***")),
    )
    assert (
        p.secret_str().unsafe == "pkcs11:object=a%3Bb%2Fc%20%C3%A4;id=%00%FF;slot-id=3"
        "?pin-source=/my%20dir/pin&pin-value=x%26y%23z"
    )
    assert Pkcs11Uri.try_parse(p.secret_str().unsafe) == p


def test_pkcs11uri_masks_pin_value():
    p = Pkcs11Uri.try_parse("pkcs11:token=a?pin-source=/pin&pin-value=1234")
    assert str(p) == "pkcs11:token=a?pin-source=/pin&pin-value=***"
    assert f"'{p}'" == "'pkcs11:token=a?pin-source=/pin&pin-value=***'"
    assert "1234" not in repr(p)


@pytest.mark.parametrize("scheme", ["", "file:", "file://"])
def test_pkcs11uri_pin_source_pct_decoded(tmp_path, scheme):
    pin_file = tmp_path / "my pin"
    pin_file.write_text("1234")
    p = Pkcs11Uri.try_parse(
        f"pkcs11:token=t?pin-source={scheme}{str(pin_file).replace(' ', '%20')}"
    )
    assert p.qattr.pin_source == f"{scheme}{pin_file}"
    assert p.pin_source_content() == b"1234\n"


def test_pkcs11_uri_unparse():
    p = Pkcs11Uri(
        token="MyHSM",
        object="habCA1",
        qattr=Pkcs11UriQattr(pin_source="/run/password.txt", module_name="libpkcs11.so"),
    )
    assert (
        str(p)
        == "pkcs11:token=MyHSM;object=habCA1?pin-source=/run/password.txt&module-name=libpkcs11.so"
    )


def test_pkcs11_to_private_cert_pair():
    prototype = Pkcs11Uri(
        token="MyHSM",
        object="habCA1",
        qattr=Pkcs11UriQattr(pin_source="/run/password.txt", module_name="libpkcs11.so"),
    )
    for pkcs11_type in ["private", "cert", None]:
        uri = replace(prototype, type=pkcs11_type)
        private, cert = uri.to_private_cert_pair()
        assert private.type == "private"
        assert cert.type == "cert"


@pytest.mark.parametrize(
    ("qattr", "login"),
    [
        (Pkcs11UriQattr(pin_source="/dev/null"), True),
        (Pkcs11UriQattr(pin_value=SecretStr("1234", masked="***")), True),
        (Pkcs11UriQattr(), False),
        (None, False),
    ],
)
def test_pkcs11_login_only_with_pin(subprocess_fake_run, qattr, login):
    P11Kit.generate_keypair(Pkcs11Uri(token="t", qattr=qattr), "k", KeyProperties())
    assert ("--login" in subprocess_fake_run.call_args.args[0]) == login


class FakeToken:
    """Token whose module optionally destroys related objects along with the private key."""

    def __init__(self, cascade: bool):
        self.cascade = cascade
        self.objects = set(Pkcs11ObjectType)
        self.listed = 0
        self.deleted: list[Pkcs11ObjectType | None] = []

    def list_objects(self, scope, login):
        self.listed += 1
        return [Pkcs11Object(replace(scope, type=t), "k", "6b") for t in self.objects]

    def delete_object(self, uri):
        if uri.type not in self.objects:
            raise OpensighubError(f"Failed to delete object '{uri}': no matching object")
        self.deleted.append(uri.type)
        self.objects.discard(uri.type)
        if self.cascade and uri.type == "private":
            self.objects -= {"public", "cert"}


@pytest.mark.parametrize("cascade", [False, True])
def test_pkcs11_delete_key_and_cert_deletes_private_key_last(monkeypatch, cascade):
    token = FakeToken(cascade)
    monkeypatch.setattr(P11Kit, "_list_objects", token.list_objects)
    monkeypatch.setattr(P11Kit, "delete_object", token.delete_object)
    deleted = P11Kit.delete_key_and_cert(Pkcs11Uri(token="t", object="k"))
    assert deleted == {"private", "public", "cert"}
    assert token.deleted == ["cert", "public", "private"]
    assert token.listed == 1
    assert token.objects == {"secret-key", "data"}


def test_p11kit_resolve_refuses_ambiguous_class(monkeypatch):
    uri = Pkcs11Uri(token="t", object="k")
    objects = [
        Pkcs11Object(replace(uri, token="t1", type=Pkcs11ObjectType.PRIVATE), "k", "6b"),
        Pkcs11Object(replace(uri, token="t1", type=Pkcs11ObjectType.CERT), "k", "6b"),
        Pkcs11Object(replace(uri, token="t2", type=Pkcs11ObjectType.PRIVATE), "k", "6b"),
    ]
    monkeypatch.setattr(P11Kit, "_list_objects", lambda uri, login: objects)
    with pytest.raises(
        OpensighubError,
        match="'pkcs11:token=t;object=k' matches multiple private objects: .*t1.*t2",
    ):
        P11Kit.resolve(uri)
    monkeypatch.setattr(P11Kit, "_list_objects", lambda uri, login: objects[:2])
    assert set(P11Kit.resolve(uri)) == {Pkcs11ObjectType.PRIVATE, Pkcs11ObjectType.CERT}


@pytest.mark.parametrize(
    ("listed", "error"),
    [
        (b"pkcs11:model=m;manufacturer=v;serial=1;token=t\n", None),
        (b"", "No token matches 'pkcs11:token=t?pin-source=/pin'"),
        (
            b"pkcs11:serial=1;token=t\npkcs11:serial=2;token=t\n",
            "'pkcs11:token=t?pin-source=/pin' matches multiple tokens: pkcs11:serial=1;token=t, pkcs11:serial=2;token=t",
        ),
    ],
)
def test_p11kit_resolve_token(subprocess_fake_run, listed, error):
    subprocess_fake_run.return_value.stdout = listed
    qattr = Pkcs11UriQattr(pin_source="/pin")
    if error:
        with pytest.raises(OpensighubError, match=re.escape(error)):
            P11Kit.resolve_token(Pkcs11Uri(token="t", qattr=qattr))
    else:
        token_uri = P11Kit.resolve_token(Pkcs11Uri(token="t", qattr=qattr))
        assert (token_uri.serial, token_uri.model, token_uri.qattr) == ("1", "m", qattr)


@pytest.mark.parametrize("cert_id", [b"other", None])
def test_p11kit_resolve_refuses_different_ids(monkeypatch, cert_id):
    uri = Pkcs11Uri(token="t", object="k")
    key = Pkcs11Object(replace(uri, type=Pkcs11ObjectType.PRIVATE, id=b"k"), "k", "6b")
    cert = Pkcs11Object(replace(uri, type=Pkcs11ObjectType.CERT, id=cert_id), "k", "")
    monkeypatch.setattr(P11Kit, "_list_objects", lambda uri, login: [key, cert])
    with pytest.raises(
        OpensighubError, match="'pkcs11:token=t;object=k' matches objects with different IDs"
    ):
        P11Kit.resolve(uri)


def test_p11kit_import_object_sets_id(subprocess_fake_run):
    P11Kit.import_object(Pkcs11Uri(token="t"), Path("c.pem"), "k", b"k")
    assert ["--label", "k", "--id", "6b"] == subprocess_fake_run.call_args.args[0][3:7]


@pytest.mark.parametrize(
    "data", [b"hello\n", b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"]
)
def test_x509_load_rejects_non_certificates(data):
    with pytest.raises(OpensighubError, match="'c.pem' is not a PEM or DER encoded certificate"):
        x509_load(data, "c.pem")


@pytest.mark.parametrize(
    ("algorithm", "key_type"),
    [
        (["rsa:2048"], KeyType.RSA),
        (["rsa-pss", "-pkeyopt", "rsa_keygen_bits:2048"], KeyType.RSA),
        (["ec", "-pkeyopt", "ec_paramgen_curve:P-256"], KeyType.ECDSA),
        (["ML-DSA-44"], KeyType.ML_DSA),
        (["ML-DSA-65"], KeyType.ML_DSA),
        (["ML-DSA-87"], KeyType.ML_DSA),
    ],
)
def test_x509_key_type(make_cert, algorithm, key_type):
    assert x509_key_type(make_cert(*algorithm)) is key_type


def test_x509_key_type_unsupported(make_cert):
    cert = make_cert("ed25519")
    with pytest.raises(
        OpensighubError,
        match=re.escape(f"Unsupported key type 1.3.101.112 in certificate '{cert}'"),
    ):
        x509_key_type(cert)


def test_basic_constraints_pathlen_requires_ca():
    with pytest.raises(OpensighubError, match="pathlen is only valid for a CA certificate"):
        BasicConstraints(pathlen=1)


def test_run_tool_masks_secrets_and_wraps_errors(capfd):
    script = "import sys; print(sys.argv[1], file=sys.stderr); sys.exit(3)"
    cmd = SecretList([sys.executable, "-c", script, "x" + SecretStr("1234", masked="***")])
    with pytest.raises(OpensighubError) as e:
        run_tool(cmd)
    assert "exit code 3" in str(e.value)
    err = capfd.readouterr().err
    assert "x***" in err and "1234" not in err
    with pytest.raises(OpensighubError, match="not-a-tool failed"):
        run_tool(["/nonexistent/not-a-tool"])
