# SPDX-FileCopyrightText: 2026 Linutronix GmbH
#
# SPDX-License-Identifier: 0BSD

import subprocess
from dataclasses import replace
from datetime import UTC, datetime

import pytest
import yaml
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID

from opensighub.config import Config, QualifiedSignerPath
from opensighub.setup import (
    ExtendedKeyUsage,
    KeyInfoColumn,
    KeyProperties,
    KeyType,
    Subject,
    _check_issuer,
    generate_csr,
    get_key_info,
    setup_assign,
    setup_delkey,
    setup_exportcert,
    setup_genkey,
    setup_importcert,
    setup_unassign,
)
from opensighub.tools import OpenSSL, P11Kit
from opensighub.util import BasicConstraints, OpensighubError, Pkcs11ObjectType, Pkcs11Uri, X509Info

UEFI = QualifiedSignerPath.parse("uefi")


def test_setup_genkey_requires_softhsm_setup_first(tmp_path, monkeypatch, unit_config):
    monkeypatch.setattr("opensighub.setup.user_data_path", lambda name: tmp_path / "data")
    unit_config._source = tmp_path / "config.yaml"
    with pytest.raises(OpensighubError, match="opensighub setup softhsm"):
        setup_genkey(unit_config, "opensighub-test", KeyProperties())


@pytest.mark.parametrize(
    ("on_token", "generates", "error"),
    [
        ({"k": ["cert"]}, False, "Objects with label 'k' already exist"),
        ({"k": ["private", "public"]}, False, "Objects with label 'k' already exist"),
        ({"other": ["private"]}, False, "Objects with ID 'k' already exist"),
        ({}, False, "Generated key not available under 'pkcs11:token=t;serial=1;object=k;id=%6B'"),
        ({}, True, None),
    ],
)
def test_setup_genkey_refuses_foreign_objects(
    tmp_path, monkeypatch, unit_config, on_token, generates, error
):
    unit_config._source = tmp_path / "config.yaml"
    token_uri = Pkcs11Uri(token="t", serial="1")
    objects = dict(on_token)

    def resolve(uri, login=False):
        labels = (
            [uri.object]
            if uri.object
            else [lbl for lbl in objects if uri.id == b"k" and lbl != "k"]
        )
        return {Pkcs11ObjectType(t): uri for lbl in labels for t in objects.get(lbl, [])}

    def generate_keypair(token_uri, key_id, key_properties):
        if generates:
            objects[key_id] = ["private", "public"]

    monkeypatch.setattr(P11Kit, "resolve_token", lambda uri: token_uri)
    monkeypatch.setattr(P11Kit, "resolve", resolve)
    monkeypatch.setattr(P11Kit, "generate_keypair", generate_keypair)
    monkeypatch.setattr(OpenSSL, "generate_csr", lambda *args: None)
    monkeypatch.setattr("opensighub.setup.issue_certificate", lambda *args: None)
    monkeypatch.setattr(P11Kit, "import_object", lambda *args: None)
    if error:
        with pytest.raises(OpensighubError, match=error):
            setup_genkey(unit_config, "k", KeyProperties(), token="t", pin_source="/pin")
        assert "k" not in unit_config.signing_keys
    else:
        setup_genkey(unit_config, "k", KeyProperties(), token="t", pin_source="/pin")
        assert (
            str(unit_config.signing_keys["k"].pkcs11_uri)
            == "pkcs11:token=t;serial=1;object=k;id=%6B"
        )


def test_setup_genkey_refuses_configured_key(tmp_path, monkeypatch, unit_config):
    unit_config._source = tmp_path / "config.yaml"
    monkeypatch.setattr(P11Kit, "resolve_token", lambda uri: Pkcs11Uri(token="t", serial="1"))
    with pytest.raises(OpensighubError, match="Key 'acme-2025-uefi' is already configured"):
        setup_genkey(unit_config, "acme-2025-uefi", KeyProperties(), token="t", pin_source="/pin")


def test_setup_delkey_unknown_key_raises(tmp_path, unit_config):
    unit_config._source = tmp_path / "config.yaml"
    with pytest.raises(OpensighubError, match="No signing key"):
        setup_delkey(unit_config, "does-not-exist")


@pytest.mark.integration
def test_setup_delkey_removes_key_from_token_and_config(
    softhsm, unit_config, tmp_path, sample_pin_file, caplog
):
    unit_config._source = tmp_path / "config.yaml"
    setup_genkey(
        unit_config,
        "delkey-integration-test",
        KeyProperties(),
        token="SoftHSM",
        pin_source=str(sample_pin_file),
    )
    assert "delkey-integration-test" in unit_config.signing_keys

    with caplog.at_level("INFO", logger="opensighub"):
        setup_delkey(unit_config, "delkey-integration-test")
    assert "delkey-integration-test" not in unit_config.signing_keys
    assert "Certificate 'delkey-integration-test' deleted from " in caplog.text
    assert "Key 'delkey-integration-test' deleted from " in caplog.text

    status = get_key_info(
        unit_config, [KeyInfoColumn.STATUS], "acme-2025-uefi"
    )  # sanity: unrelated key untouched, and openssl/token still reachable
    assert status[0][0] == "available"


def test_setup_importcert_unknown_key_raises(unit_config, unknown_cert):
    with pytest.raises(OpensighubError, match="not configured"):
        setup_importcert(unit_config, unknown_cert, key_id="does-not-exist")


def test_setup_importcert_missing_file_raises(tmp_path, unit_config):
    with pytest.raises(OpensighubError, match="not found"):
        setup_importcert(unit_config, tmp_path / "does-not-exist.pem", key_id="acme-2025-uefi")


def test_setup_importcert_no_matching_key_raises(unit_config, unknown_cert):
    with pytest.raises(OpensighubError, match="Certificate has no matching key"):
        setup_importcert(unit_config, unknown_cert)


@pytest.mark.integration
def test_setup_importcert_replaces_certificate(softhsm, unit_config, tmp_path, sample_pin_file):
    unit_config._source = tmp_path / "config.yaml"
    setup_genkey(
        unit_config,
        "importcert-integration-test",
        KeyProperties(),
        token="SoftHSM",
        pin_source=str(sample_pin_file),
    )
    key_uri = unit_config.signing_keys["importcert-integration-test"].pkcs11_uri

    new_cert = tmp_path / "new-cert.pem"
    subprocess.check_call(
        [
            "openssl",
            "req",
            "-provider",
            "pkcs11",
            "-new",
            "-batch",
            "-x509",
            "-days",
            "30",
            "-subj",
            "/CN=ca-issued-replacement/",
            "-key",
            str(replace(key_uri, type="private")),
            "-out",
            str(new_cert),
        ]
    )

    setup_importcert(
        unit_config, new_cert, key_id="importcert-integration-test", force_overwrite=True
    )

    cert_pem = subprocess.check_output(
        [
            "openssl",
            "storeutl",
            "-provider",
            "pkcs11",
            "-certs",
            str(replace(key_uri, type="cert")),
        ]
    )
    subject = subprocess.check_output(
        ["openssl", "x509", "-noout", "-subject"], input=cert_pem
    ).decode()
    assert "ca-issued-replacement" in subject

    status = get_key_info(unit_config, [KeyInfoColumn.STATUS], "importcert-integration-test")
    assert status[0][0] == "available"


@pytest.mark.integration
def test_setup_importcert_finds_matching_key_without_key_id(
    softhsm, unit_config, tmp_path, sample_pin_file
):
    unit_config._source = tmp_path / "config.yaml"
    setup_genkey(
        unit_config,
        "importcert-autodetect-test",
        KeyProperties(),
        token="SoftHSM",
        pin_source=str(sample_pin_file),
    )
    key_uri = unit_config.signing_keys["importcert-autodetect-test"].pkcs11_uri

    new_cert = tmp_path / "new-cert.pem"
    subprocess.check_call(
        [
            "openssl",
            "req",
            "-provider",
            "pkcs11",
            "-new",
            "-batch",
            "-x509",
            "-days",
            "30",
            "-subj",
            "/CN=ca-issued-autodetect/",
            "-key",
            str(replace(key_uri, type="private")),
            "-out",
            str(new_cert),
        ]
    )

    setup_importcert(unit_config, new_cert, force_overwrite=True)

    cert_pem = subprocess.check_output(
        [
            "openssl",
            "storeutl",
            "-provider",
            "pkcs11",
            "-certs",
            str(replace(key_uri, type="cert")),
        ]
    )
    subject = subprocess.check_output(
        ["openssl", "x509", "-noout", "-subject"], input=cert_pem
    ).decode()
    assert "ca-issued-autodetect" in subject


@pytest.mark.integration
def test_setup_csr(softhsm_shared, integration_config, tmp_path):
    generate_csr(
        integration_config,
        "acme-2025-swu",
        tmp_path,
        Subject(
            country="DE",
            organization="opensighub test suite",
            common_name="opensighub test signer",
        ),
    )
    assert (tmp_path / "acme-2025-swu.csr").exists()


@pytest.mark.integration
def test_setup_csr_purpose_requests_extended_key_usage(
    softhsm_shared, integration_config, tmp_path
):
    generate_csr(
        integration_config,
        "acme-2025-swu",
        tmp_path,
        Subject(common_name="opensighub test signer"),
        purpose=[ExtendedKeyUsage.CODE_SIGNING, ExtendedKeyUsage.TIME_STAMPING],
    )
    csr_text = subprocess.check_output(
        ["openssl", "req", "-in", str(tmp_path / "acme-2025-swu.csr"), "-noout", "-text"]
    ).decode()
    assert "X509v3 Extended Key Usage" in csr_text
    assert "Code Signing" in csr_text
    assert "Time Stamping" in csr_text


@pytest.mark.integration
def test_setup_csr_without_purpose_omits_extended_key_usage(
    softhsm_shared, integration_config, tmp_path
):
    generate_csr(
        integration_config,
        "acme-2025-swu",
        tmp_path,
        Subject(common_name="opensighub test signer"),
    )
    csr_text = subprocess.check_output(
        ["openssl", "req", "-in", str(tmp_path / "acme-2025-swu.csr"), "-noout", "-text"]
    ).decode()
    assert "Extended Key Usage" not in csr_text


def test_setup_get_key_info_name_uri(unit_config):
    key_info = get_key_info(
        unit_config, [KeyInfoColumn.KEYID, KeyInfoColumn.URI], key_id="acme-2025-uefi"
    )
    assert len(key_info) == 1
    assert key_info[0][0] == "acme-2025-uefi"
    assert key_info[0][1].startswith("pkcs11:token=SoftHSM;object=habIMG11?pin-source=")


def test_setup_get_key_info_all_name_uri(unit_config):
    key_info = get_key_info(unit_config, [KeyInfoColumn.KEYID, KeyInfoColumn.URI])
    assert len(key_info) == 9
    for columns in key_info:
        assert len(columns) == 2


@pytest.mark.integration
def test_setup_get_key_info_status(softhsm_shared, integration_config):
    key_info = get_key_info(integration_config, [KeyInfoColumn.STATUS], "acme-2025-uefi")
    assert len(key_info) == 1
    assert key_info[0][0] == "available"


@pytest.mark.integration
def test_setup_get_key_info_status_multiple_keys_preserves_order(
    softhsm_shared, integration_config
):
    key_info = get_key_info(integration_config, [KeyInfoColumn.KEYID, KeyInfoColumn.STATUS])
    assert [row[0] for row in key_info] == list(integration_config.signing_keys.keys())
    for row in key_info:
        assert row[1] in ("available", "loginrequired", "offline", "invalid")
    uefi_row = next(row for row in key_info if row[0] == "acme-2025-uefi")
    assert uefi_row[1] == "available"


def test_setup_assign_unknown_key_raises(tmp_path, unit_config):
    unit_config._source = tmp_path / "config.yaml"
    with pytest.raises(OpensighubError, match="No signing key 'nope'"):
        setup_assign(unit_config, "nope", [QualifiedSignerPath.parse("uefi")])


def test_setup_assign_needs_confirmation(tmp_path, unit_config):
    unit_config._source = tmp_path / "config.yaml"
    product1_uefi = [QualifiedSignerPath.parse("product1/uefi")]
    uefi = [QualifiedSignerPath.parse("uefi")]
    setup_assign(unit_config, "acme-2025-uefi", uefi)
    with pytest.raises(
        OpensighubError,
        match="Profile 'product1' does not exist. Pass -y/--yes to create it automatically.",
    ):
        setup_assign(unit_config, "acme-2025-swu", product1_uefi)
    with pytest.raises(
        OpensighubError,
        match="Signer 'uefi' already uses key 'acme-2025-uefi'. Pass -y/--yes to replace it.",
    ):
        setup_assign(unit_config, "acme-2025-swu", uefi)
    setup_assign(unit_config, "acme-2025-swu", product1_uefi + uefi, assume_yes=True)
    saved = yaml.safe_load(unit_config._source.read_text())
    assert saved["profiles"] == {"product1": {"uefi": {"key": "acme-2025-swu"}}}
    assert saved["uefi"]["key"] == "acme-2025-swu"
    assert "myvar" in saved["uefi"]["variables"]


def test_setup_unassign(tmp_path, unit_config, caplog):
    unit_config._source = tmp_path / "config.yaml"
    unit_config.add_profile("product1")
    signers = ["uefi", "hab4:img_key", "product1/uefi"]
    with caplog.at_level("INFO", logger="opensighub"):
        setup_unassign(unit_config, [QualifiedSignerPath.parse(s) for s in signers])
    assert "Signer 'product1/uefi' has no key assigned" in caplog.text
    saved = yaml.safe_load(unit_config._source.read_text())
    assert "key" not in saved["uefi"]
    assert "myvar" in saved["uefi"]["variables"]
    assert "img_key" not in saved["hab4"]
    assert saved["hab4"]["csf_key"] == "acme-2025-hab4-csf"
    assert "acme-2025-uefi" in saved["signing-keys"]
    with pytest.raises(
        OpensighubError, match=f"Profile 'nope' not defined in {unit_config._source}"
    ):
        setup_unassign(unit_config, [QualifiedSignerPath.parse("nope/uefi")])


def test_setup_genkey_refuses_assign_before_creating_key(tmp_path, monkeypatch, unit_config):
    unit_config._source = tmp_path / "config.yaml"
    monkeypatch.setattr(P11Kit, "resolve_token", lambda uri: Pkcs11Uri(token="t", serial="1"))
    monkeypatch.setattr(P11Kit, "resolve", lambda uri, login=False: {})
    monkeypatch.setattr(P11Kit, "generate_keypair", None)
    with pytest.raises(
        OpensighubError,
        match="Signer 'swu' already uses key 'acme-2025-swu'. Pass -y/--yes to replace it.",
    ):
        setup_genkey(
            unit_config,
            "k",
            KeyProperties(),
            token="t",
            pin_source="/pin",
            use_for=[QualifiedSignerPath.parse("swu")],
        )
    assert "k" not in unit_config.signing_keys


@pytest.mark.integration
def test_setup_genkey_creates_profile_with_yes(softhsm, unit_config, tmp_path, sample_pin_file):
    unit_config._source = tmp_path / "config.yaml"
    setup_genkey(
        unit_config,
        "product1-uefi",
        KeyProperties(),
        token="SoftHSM",
        pin_source=str(sample_pin_file),
        use_for=[
            QualifiedSignerPath.parse("product1/uefi"),
            QualifiedSignerPath.parse("product1/swu"),
        ],
        assume_yes=True,
    )
    assert unit_config.profiles["product1"].uefi.key.cfg_id == "product1-uefi"
    assert unit_config.profiles["product1"].swu.key.cfg_id == "product1-uefi"
    assert unit_config.default_profile.uefi.key.cfg_id != "product1-uefi"


def _setup_genkey_ec(config, key_id, pin_file, **kwargs):
    setup_genkey(
        config,
        key_id,
        KeyProperties(key_type=KeyType.ECDSA, curve="secp256r1"),
        token="SoftHSM",
        pin_source=str(pin_file),
        **kwargs,
    )


@pytest.mark.integration
def test_setup_genkey_issues_chain_from_issuers(
    softhsm, unit_config, tmp_path, token_cert, sample_pin_file
):
    unit_config._source = tmp_path / "config.yaml"
    _setup_genkey_ec(
        unit_config,
        "test-root",
        sample_pin_file,
        basic_constraints=BasicConstraints(ca=True, pathlen=1),
        subject=Subject(organization="ACME", common_name="ACME Root CA"),
    )
    _setup_genkey_ec(
        unit_config,
        "test-int",
        sample_pin_file,
        issuer="test-root",
        basic_constraints=BasicConstraints(ca=True, pathlen=0),
    )
    _setup_genkey_ec(
        unit_config,
        "test-leaf",
        sample_pin_file,
        issuer="test-int",
        use_for=[UEFI],
        assume_yes=True,
    )

    root, inter, leaf = (token_cert(k) for k in ("test-root", "test-int", "test-leaf"))
    subprocess.check_call(
        ["openssl", "verify", "-CAfile", str(root), "-untrusted", str(inter), str(leaf)]
    )
    root_cert, leaf_cert = (x509.load_pem_x509_certificate(c.read_bytes()) for c in (root, leaf))
    assert root_cert.subject.rfc4514_string() == "CN=ACME Root CA,O=ACME"
    root_bc = root_cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    assert (root_bc.ca, root_bc.path_length) == (True, 1)
    with pytest.raises(x509.ExtensionNotFound):
        root_cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
    assert leaf_cert.subject.rfc4514_string() == "CN=test-leaf"
    leaf_bc = leaf_cert.extensions.get_extension_for_class(x509.BasicConstraints)
    assert leaf_bc.critical and not leaf_bc.value.ca
    leaf_eku = leaf_cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert ExtendedKeyUsageOID.CODE_SIGNING in leaf_eku
    assert unit_config.signing_keys["test-leaf"].issuer.cfg_id == "test-int"
    assert unit_config.uefi.key.cfg_id == "test-leaf"
    reloaded = Config.from_dict(yaml.safe_load(unit_config._source.read_text()))
    assert reloaded.signing_keys["test-int"].issuer.cfg_id == "test-root"


@pytest.mark.integration
def test_setup_ca_key_for_signer_warns(softhsm, unit_config, tmp_path, sample_pin_file, caplog):
    unit_config._source = tmp_path / "config.yaml"
    with caplog.at_level("WARNING", logger="opensighub"):
        _setup_genkey_ec(
            unit_config,
            "test-root",
            sample_pin_file,
            basic_constraints=BasicConstraints(ca=True),
            use_for=[UEFI],
            assume_yes=True,
        )
    assert "CA key 'test-root' is also used to sign artifacts" in caplog.text
    caplog.clear()
    with caplog.at_level("WARNING", logger="opensighub"):
        setup_assign(unit_config, "test-root", [QualifiedSignerPath.parse("swu")], assume_yes=True)
    assert "CA key 'test-root' is also used to sign artifacts" in caplog.text
    caplog.clear()
    _setup_genkey_ec(unit_config, "test-leaf", sample_pin_file, issuer="test-root")
    with caplog.at_level("WARNING", logger="opensighub"):
        setup_assign(unit_config, "test-leaf", [QualifiedSignerPath.parse("swu")], assume_yes=True)
    assert "CA key" not in caplog.text


@pytest.mark.integration
def test_setup_genkey_validity(softhsm, unit_config, tmp_path, token_cert, sample_pin_file):
    unit_config._source = tmp_path / "config.yaml"
    _setup_genkey_ec(
        unit_config, "test-root", sample_pin_file, basic_constraints=BasicConstraints(ca=True)
    )
    _setup_genkey_ec(
        unit_config,
        "test-int",
        sample_pin_file,
        issuer="test-root",
        basic_constraints=BasicConstraints(ca=True),
    )
    _setup_genkey_ec(unit_config, "test-leaf", sample_pin_file, issuer="test-int")
    for key_id, days in (("test-root", 3650), ("test-int", 1825), ("test-leaf", 1095)):
        info = X509Info.from_file(token_cert(key_id))
        assert (info.not_after - info.not_before).days == days
    with pytest.raises(
        OpensighubError,
        match="Validity of 1825 days exceeds the remaining 1824 days of issuer 'test-int'",
    ):
        _setup_genkey_ec(unit_config, "test-leaf2", sample_pin_file, issuer="test-int", days=1825)


@pytest.mark.integration
def test_setup_genkey_rejects_non_ca_issuer(softhsm, unit_config, tmp_path, sample_pin_file):
    unit_config._source = tmp_path / "config.yaml"
    _setup_genkey_ec(unit_config, "test-leaf", sample_pin_file)
    with pytest.raises(
        OpensighubError, match="Certificate of issuer 'test-leaf' is not a CA certificate"
    ):
        _setup_genkey_ec(unit_config, "test-child", sample_pin_file, issuer="test-leaf")


@pytest.mark.parametrize("pathlen", [None, 1])
def test_check_issuer_rejects_pathlen_not_below_issuer(pathlen):
    validity = (datetime(2026, 1, 1, tzinfo=UTC), datetime(9999, 1, 1, tzinfo=UTC))
    issuer = X509Info("1", "CN=root", *validity, BasicConstraints(True, 1))
    with pytest.raises(OpensighubError, match="pathlen must be lower than issuer pathlen 1"):
        _check_issuer("r", issuer, BasicConstraints(ca=True, pathlen=pathlen), 1)


@pytest.mark.integration
def test_setup_genkey_rejects_ca_below_pathlen_zero(
    softhsm, unit_config, tmp_path, sample_pin_file
):
    unit_config._source = tmp_path / "config.yaml"
    _setup_genkey_ec(
        unit_config,
        "test-root",
        sample_pin_file,
        basic_constraints=BasicConstraints(ca=True, pathlen=0),
    )
    with pytest.raises(
        OpensighubError, match="Issuer 'test-root' has pathlen 0 and cannot issue CA certificates"
    ):
        _setup_genkey_ec(
            unit_config,
            "test-int",
            sample_pin_file,
            issuer="test-root",
            basic_constraints=BasicConstraints(ca=True),
        )


def test_setup_genkey_unknown_issuer_raises(tmp_path, unit_config):
    unit_config._source = tmp_path / "config.yaml"
    with pytest.raises(OpensighubError, match="Unknown issuer key 'nope'"):
        setup_genkey(unit_config, "k", KeyProperties(), token="SoftHSM", issuer="nope")


@pytest.mark.integration
def test_setup_exportcert_chain(softhsm, unit_config, tmp_path, sample_pin_file, capsys):
    unit_config._source = tmp_path / "config.yaml"
    _setup_genkey_ec(
        unit_config, "test-root", sample_pin_file, basic_constraints=BasicConstraints(ca=True)
    )
    _setup_genkey_ec(
        unit_config,
        "test-int",
        sample_pin_file,
        issuer="test-root",
        basic_constraints=BasicConstraints(ca=True),
    )
    _setup_genkey_ec(unit_config, "test-leaf", sample_pin_file, issuer="test-int")

    chain = tmp_path / "chain.pem"
    setup_exportcert(unit_config, "test-leaf", chain=True, outfile=chain)
    pem = chain.read_text()
    assert pem.count("BEGIN CERTIFICATE") == 3
    assert X509Info.from_file(chain).subject == "/CN=test-leaf"

    setup_exportcert(unit_config, "test-root")
    root_pem = capsys.readouterr().out
    assert root_pem.count("BEGIN CERTIFICATE") == 1
    assert pem.endswith(root_pem)


@pytest.mark.integration
def test_setup_delkey_refuses_issuer_unless_confirmed(
    softhsm, unit_config, tmp_path, sample_pin_file
):
    unit_config._source = tmp_path / "config.yaml"
    _setup_genkey_ec(
        unit_config, "test-root", sample_pin_file, basic_constraints=BasicConstraints(ca=True)
    )
    _setup_genkey_ec(unit_config, "test-leaf", sample_pin_file, issuer="test-root")
    with pytest.raises(
        OpensighubError,
        match="Key 'test-root' is the issuer of test-leaf. Pass -y/--yes to delete it.",
    ):
        setup_delkey(unit_config, "test-root")
    setup_delkey(unit_config, "test-root", assume_yes=True)
    assert unit_config.signing_keys["test-leaf"].issuer is None


@pytest.mark.integration
def test_setup_importcert_requires_issuer(
    softhsm, unit_config, tmp_path, self_signed_cert, sample_pin_file
):
    unit_config._source = tmp_path / "config.yaml"
    _setup_genkey_ec(
        unit_config, "test-root", sample_pin_file, basic_constraints=BasicConstraints(ca=True)
    )
    _setup_genkey_ec(unit_config, "test-leaf", sample_pin_file, issuer="test-root")
    with pytest.raises(
        OpensighubError, match="Certificate of 'test-leaf' was not issued by its issuer 'test-root'"
    ):
        setup_importcert(
            unit_config, self_signed_cert("test-leaf"), key_id="test-leaf", force_overwrite=True
        )
