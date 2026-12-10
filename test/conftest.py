# SPDX-FileCopyrightText: 2026 Linutronix GmbH
#
# SPDX-License-Identifier: 0BSD

import contextlib
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
from dataclasses import replace
from pathlib import Path
from unittest.mock import MagicMock

import pytest
import yaml

from opensighub.config import Config
from opensighub.tools import OpenSSL, P11Kit, Swugenerator
from opensighub.util import BasicConstraints, OpensighubError, Pkcs11ObjectType, Subject


def pytest_collection_modifyitems(items):
    for item in items:
        if not any(m.name in ("integration", "live") for m in item.iter_markers()):
            item.add_marker(pytest.mark.unit)


def pytest_addoption(parser):
    parser.addoption(
        "--sign-file-path",
        action="store",
        help="Path to sign-file",
    )
    parser.addoption(
        "--optee-scripts-path",
        action="store",
        help="Path to optee scripts",
    )
    parser.addoption(
        "--rpi-eeprom-tool-path",
        action="store",
        help="Path to rpi-eeprom-digest tool",
    )
    parser.addoption(
        "--build-dir",
        action="store",
        help="Directory where test artifacts where built. Defaults to test/build/.",
    )


def pytest_generate_tests(metafunc):
    sign_file_path = metafunc.config.getoption("sign_file_path")
    optee_scripts_path = metafunc.config.getoption("optee_scripts_path")
    rpi_eeprom_tool_path = metafunc.config.getoption("rpi_eeprom_tool_path")

    # assemble PATH
    path_parts = [os.environ.get("PATH", "")]
    if sign_file_path:
        path_parts.append(sign_file_path)

    if optee_scripts_path:
        path_parts.append(optee_scripts_path)

    if rpi_eeprom_tool_path:
        path_parts.append(rpi_eeprom_tool_path)

    os.environ["PATH"] = ":".join(path_parts)


@pytest.fixture(scope="session")
def project_root_path(request):
    return request.config.rootpath


@pytest.fixture(scope="session")
def build_dir(request, project_root_path):
    build_dir_opt = request.config.getoption("build_dir")
    if build_dir_opt:
        return Path(build_dir_opt)
    return project_root_path / "test" / "build"


def _write_softhsm2_conf(tmp_path: Path) -> tuple[Path, Path]:
    token_dir = tmp_path / "softhsm2-tokens"
    token_dir.mkdir()
    conf_file = tmp_path / "softhsm2.conf"
    conf_file.write_text(
        f"directories.tokendir = {token_dir}\nobjectstore.backend = file\nlog.level = INFO\n"
    )

    openssl_conf = tmp_path / "openssl.cnf"
    openssl_conf.write_text("""\
openssl_conf = openssl_init

[openssl_init]
providers = provider_sect

[provider_sect]
default = default_sect
pkcs11 = pkcs11_sect

[default_sect]
activate = 1

[pkcs11_sect]
activate = 1
# work around openssl-projects/pkcs11-provider#634, #187
pkcs11-module-block-operations = digest
# work around softhsm/SoftHSMv2#729, #780, #897
pkcs11-module-quirks = no-deinit
""")
    return conf_file, openssl_conf


@pytest.fixture
def softhsm2_conf(tmp_path, monkeypatch):
    conf_file, openssl_conf = _write_softhsm2_conf(tmp_path)
    monkeypatch.setenv("SOFTHSM2_CONF", str(conf_file))
    monkeypatch.setenv("OPENSSL_CONF", str(openssl_conf))
    return conf_file


@pytest.fixture(scope="session")
def softhsm2_conf_shared(tmp_path_factory):
    conf_file, openssl_conf = _write_softhsm2_conf(tmp_path_factory.mktemp("softhsm2-shared"))
    os.environ["SOFTHSM2_CONF"] = str(conf_file)
    os.environ["OPENSSL_CONF"] = str(openssl_conf)
    return conf_file


def _enroll_softhsm(project_root_path: Path) -> None:
    cmd = [
        "softhsm2-util",
        "--init-token",
        "--free",
        "--label",
        "SoftHSM",
        "--pin",
        "1234",
        "--so-pin",
        "5678",
    ]
    subprocess.check_call(cmd)
    subprocess.check_call([project_root_path / "test" / "scripts" / "enroll_test_pki.sh"])


@pytest.fixture
def softhsm(softhsm2_conf, project_root_path):
    """Fresh token per test. Use only for tests that create/delete/modify token objects."""
    _enroll_softhsm(project_root_path)


@contextlib.contextmanager
def skip_if_unsupported():
    try:
        yield
    except OpensighubError as e:
        pytest.skip(str(e))


def _pkcs11_provider_version() -> str:
    cmd = ["openssl", "list", "-providers", "-provider", "pkcs11"]
    output = subprocess.run(cmd, check=True, capture_output=True, text=True).stdout
    match = re.search(r"name: PKCS#11 Provider\s+version: (\S+)", output)
    assert match, f"no version of pkcs11-provider in: {output}"
    return match[1]


@pytest.fixture
def softhsm_ml_dsa(softhsm):
    """Fresh token per test, skips the test if ML-DSA is not supported."""
    with skip_if_unsupported():
        P11Kit.ensure_features([P11Kit.Feature.PARAMETER_SET])
    cmd = ["p11-kit", "list-mechanisms", "pkcs11:token=SoftHSM"]
    if "ml-dsa-key-pair-gen" not in subprocess.check_output(cmd, text=True):
        pytest.skip("SoftHSM does not support ML-DSA")
    version = _pkcs11_provider_version()
    if tuple(map(int, version.split(".")[:2])) < (1, 2):
        pytest.skip(f"ML-DSA signing uses pkcs11-provider, which needs >= 1.2 (found {version})")


@pytest.fixture
def swugenerator_multi_signer():
    """Skips the test if swugenerator does not support several signers."""
    swugenerator = Swugenerator.from_executable(Path("swugenerator"))
    with skip_if_unsupported():
        swugenerator.ensure_features(
            [Swugenerator.Feature.MULTIPLE_SIGNERS, Swugenerator.Feature.CMS_DIGEST_SELECTION]
        )


@pytest.fixture(scope="session")
def softhsm_shared(softhsm2_conf_shared, project_root_path):
    """Token enrolled once per test session. Use for tests that only read/sign."""
    _enroll_softhsm(project_root_path)


@pytest.fixture
def sample_pin_file(tmp_path):
    pin_file = tmp_path / "pin.txt"
    with open(pin_file, "w") as f:
        f.write("1234")
    return pin_file


@pytest.fixture
def unknown_cert(tmp_path):
    """A self-signed certificate not tied to any configured signing key."""
    cert = tmp_path / "unrelated.pem"
    subprocess.check_call(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(tmp_path / "unrelated.key"),
            "-days",
            "1",
            "-subj",
            "/CN=unrelated/",
            "-out",
            str(cert),
        ]
    )
    return cert


def _assert_build(path):
    assert path.exists(), f"{path} missing, run 'invoke build-signables' first"
    return path


@pytest.fixture
def sample_blob(build_dir):
    return _assert_build(build_dir / "hab4" / "minimal_hab4.bin")


@pytest.fixture
def sample_efi_file(build_dir):
    return _assert_build(build_dir / "efi" / "minimal.efi")


@pytest.fixture
def sample_ko_file(build_dir):
    return _assert_build(build_dir / "ko" / "minimal.ko")


@pytest.fixture
def sample_hab4csf_file(project_root_path):
    return project_root_path / "test" / "signables" / "hab4" / "minimal_hab4_csf.txt"


@pytest.fixture
def sample_ta_file(build_dir):
    uuid_file = _assert_build(build_dir / "elf" / ".uuid")
    ta_dir = build_dir / "elf"

    uuid_str = uuid_file.read_text(encoding="utf-8").strip()
    if not uuid_str:
        raise RuntimeError(f"UUID file is empty: {uuid_file}")

    return ta_dir / f"{uuid_str}.stripped.elf"


@pytest.fixture
def sample_rpi_boot_file(build_dir):
    return _assert_build(build_dir / "rpi-boot-container" / "boot.img")


@pytest.fixture
def sample_rpi_eeprom_file(build_dir):
    return _assert_build(build_dir / "rpi-eeprom" / "pieeprom.bin")


def _assert_tool(name, hint=""):
    tool = shutil.which(name)
    assert tool, f"{name} missing on PATH" + (f", {hint}" if hint else "")
    return tool


@pytest.fixture
def sign_file():
    return _assert_tool("sign-file")


@pytest.fixture
def sign_encrypt():
    return _assert_tool(
        "sign_encrypt.py",
        "pass --optee-scripts-path pointing at an OP-TEE checkout's scripts/ directory",
    )


@pytest.fixture
def rpi_eeprom_digest():
    return _assert_tool("rpi-eeprom-digest")


@pytest.fixture
def rpi_sign_bootcode():
    return _assert_tool("rpi-sign-bootcode")


@pytest.fixture
def repo_pubkey_file(project_root_path):
    return project_root_path / "test" / "trusted.d" / "debian-archive-trixie-stable.asc"


@pytest.fixture
def swu_file(build_dir):
    return _assert_build(build_dir / "swu" / "out.swu")


@pytest.fixture
def signing_config_yaml_block(sample_pin_file):
    return f"""signing-keys:
  acme-2025-hab4-srk1:
    pkcs11_uri: "pkcs11:token=SoftHSM;object=habSRK1CA?pin-source=file:{sample_pin_file}"
  acme-2025-hab4-srk2:
    pkcs11_uri: "pkcs11:token=SoftHSM;object=habSRK2CA?pin-source=file:{sample_pin_file}"
  acme-2025-uefi:
    pkcs11_uri: "pkcs11:token=SoftHSM;object=habIMG11?pin-source=file:{sample_pin_file}"
  acme-2025-kernelmodules:
    pkcs11_uri: "pkcs11:token=SoftHSM;object=habIMG11?pin-source=file:{sample_pin_file}"
  acme-2025-hab4-img:
    pkcs11_uri: "pkcs11:token=SoftHSM;object=habIMG11?pin-source=file:{sample_pin_file}"
    issuer: acme-2025-hab4-srk1
  acme-2025-hab4-csf:
    pkcs11_uri: "pkcs11:token=SoftHSM;object=habCSF11?pin-source=file:{sample_pin_file}"
    issuer: acme-2025-hab4-srk1
  acme-2025-ta-root:
    pkcs11_uri: "pkcs11:token=SoftHSM;object=ta-root-key?pin-source=file:{sample_pin_file}"
  acme-2025-rpi-boot:
    pkcs11_uri: "pkcs11:token=SoftHSM;object=rpi-boot-key?pin-source=file:{sample_pin_file}"
  acme-2025-swu:
    pkcs11_uri: "pkcs11:token=SoftHSM;object=SWU?pin-source=file:{sample_pin_file}"

uefi:
  key: acme-2025-uefi
  variables:
    myvar:
      attributes: ["BOOTSERVICE_ACCESS", "NON_VOLATILE"]
      guid: 5feb76ef-8320-47b1-ba80-1e23b8a25286
      key: acme-2025-uefi

kernel_modules:
  key: acme-2025-uefi

optee_ta:
  key: acme-2025-ta-root
  hash: sha256
  padding: pss
  saltlen: digest

hab4:
  img_key: acme-2025-hab4-img
  csf_key: acme-2025-hab4-csf
  srks:
  - acme-2025-hab4-srk1
  - acme-2025-hab4-srk2

rpi:
  key: acme-2025-rpi-boot
  hash: sha256
  padding: pkcs1

swu:
  key: acme-2025-swu
"""


@pytest.fixture
def unit_config_yaml(repo_pubkey_file, signing_config_yaml_block):
    return f"""---
log-level: DEBUG

archives:
  debian_org:
    deb:
      - url: http://ftp.de.debian.org/debian
      - url: http://security.debian.org/debian-security
        suffix: "-security"

archive-keyring: {repo_pubkey_file}

{signing_config_yaml_block}"""


@pytest.fixture
def apt_signing_archive(build_dir):
    archive_dir = build_dir / "apt-signing-archive"
    _assert_build(archive_dir / "Packages")
    return archive_dir


@pytest.fixture
def integration_config_yaml(repo_pubkey_file, apt_signing_archive, signing_config_yaml_block):
    return f"""---
log-level: DEBUG

archives:
  debian_org:
    deb:
      - url: http://ftp.de.debian.org/debian
      - url: http://security.debian.org/debian-security
        suffix: "-security"
  local:
    deb:
      - url: file://{apt_signing_archive}
        trusted: true

archive-keyring: {repo_pubkey_file}

{signing_config_yaml_block}"""


@pytest.fixture
def integration_config_yaml_file(tmp_path, integration_config_yaml):
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(integration_config_yaml)
    return cfg_file


@pytest.fixture
def integration_config(integration_config_yaml):
    cfg_dict = yaml.safe_load(integration_config_yaml)
    return Config.from_dict(cfg_dict)


@pytest.fixture
def unit_config(unit_config_yaml):
    # repo_pubkey_file, signing_config_yaml_block
    cfg_dict = yaml.safe_load(unit_config_yaml)
    return Config.from_dict(cfg_dict)


@pytest.fixture
def token_cert(unit_config, tmp_path):
    """Export the certificate of a key in unit_config from the token to a PEM file."""

    def _make_token_cert(key_id):
        uri = replace(unit_config.signing_keys[key_id].pkcs11_uri, type=Pkcs11ObjectType.CERT)
        cert = tmp_path / f"{key_id}.pem"
        cert.write_bytes(P11Kit.export_object(uri))
        return cert

    return _make_token_cert


@pytest.fixture
def self_signed_cert(unit_config, tmp_path):
    """Issue a self-signed certificate for a key in unit_config, bypassing its issuer."""

    def _make_self_signed_cert(key_id):
        key_uri = replace(
            unit_config.signing_keys[key_id].pkcs11_uri, type=Pkcs11ObjectType.PRIVATE
        )
        csr = tmp_path / f"{key_id}-self-signed.csr"
        cert = tmp_path / f"{key_id}-self-signed.pem"
        OpenSSL.generate_csr(key_uri, Subject(common_name=key_id), csr)
        OpenSSL.sign_csr(csr, cert, 1, key_uri, None, BasicConstraints(), ())
        return cert

    return _make_self_signed_cert


@pytest.fixture
def subprocess_fake_run(monkeypatch):
    run = MagicMock(return_value=subprocess.CompletedProcess([], 0, b"", b""))
    monkeypatch.setattr("subprocess.run", run)
    return run


@pytest.fixture
def opensighub_cli(project_root_path):
    """Start the opensighub command line in a separate process, as a user would. Each process
    leads its own process group, which is killed on teardown."""
    procs: list[subprocess.Popen] = []

    def start(*args: str | Path, **popen_kwargs) -> subprocess.Popen:
        proc = subprocess.Popen(
            [sys.executable, "-m", "opensighub.cli", *map(str, args)],
            cwd=project_root_path,
            start_new_session=True,
            **{"text": True, **popen_kwargs},
        )
        procs.append(proc)
        return proc

    yield start
    for proc in procs:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()


@pytest.fixture
def hanging_sbsign(tmp_path, monkeypatch):
    """Put an sbsign on PATH that never returns. Each call appends a line to the returned file."""
    bin_dir = tmp_path / "hanging-bin"
    bin_dir.mkdir()
    calls = tmp_path / "sbsign-calls"
    sbsign = bin_dir / "sbsign"
    sbsign.write_text(f"#!/bin/sh\necho $$ >> {shlex.quote(str(calls))}\nexec sleep 60\n")
    sbsign.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    return calls


@pytest.fixture
def fake_swugenerator(tmp_path, monkeypatch):
    """Factory to put a swugenerator of given version on PATH. The returned file holds the
    arguments of its last call."""

    def create(version):
        bin_dir = tmp_path / "fake-bin"
        bin_dir.mkdir()
        args = tmp_path / "swugenerator-args"
        swugenerator = bin_dir / "swugenerator"
        swugenerator.write_text(
            f'#!/bin/sh\necho "$@" > {shlex.quote(str(args))}\n'
            f"echo 'SWU Package Generator for SWUpdate {version}'\n"
        )
        swugenerator.chmod(0o755)
        monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
        return args

    return create


@pytest.fixture
def fake_p11_kit(tmp_path, monkeypatch):
    """Factory to put a p11-kit with given usage text on PATH."""

    def create(usage):
        bin_dir = tmp_path / "fake-bin"
        bin_dir.mkdir()
        p11_kit = bin_dir / "p11-kit"
        p11_kit.write_text(f"#!/bin/sh\necho {shlex.quote(usage)}\n")
        p11_kit.chmod(0o755)
        monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")

    return create


@pytest.fixture
def make_cert(tmp_path):
    """Factory to create a self-signed certificate with a key of given openssl algorithm."""

    def create(*algorithm):
        cert = tmp_path / "cert.pem"
        cmd = ["openssl", "req", "-x509", "-nodes", "-subj", "/CN=test", "-newkey", *algorithm]
        cmd += ["-keyout", str(tmp_path / "key.pem"), "-out", str(cert)]
        subprocess.run(cmd, check=True, capture_output=True)
        return cert

    return create
