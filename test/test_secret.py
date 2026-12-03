# SPDX-FileCopyrightText: 2026 Linutronix GmbH
#
# SPDX-License-Identifier: 0BSD

import pickle
import subprocess
import sys

import pytest

from opensighub.secret import SecretList, SecretStr


def test_secret_str_shows_masked_form():
    pin = SecretStr("1234", masked="***")
    assert pin == "***"
    assert f"pin {pin}" == "pin ***"
    assert pin.unsafe == "1234"


def test_secret_str_keeps_secret_through_add_and_join():
    built = "pin-value=" + SecretStr("1234", masked="***") + "&x"
    assert built == "pin-value=***&x"
    assert built.unsafe == "pin-value=1234&x"
    joined = SecretStr(";").join(["a", built])
    assert joined == "a;pin-value=***&x"
    assert joined.unsafe == "a;pin-value=1234&x"


def test_secret_str_atomic_secrets():
    assert SecretStr(";").atomic_secrets == frozenset()
    joined = SecretStr(";").join(["a", "k=" + SecretStr("1234", masked="***")])
    assert joined.atomic_secrets == {("1234", "***")}


def test_secret_str_pickle():
    restored = pickle.loads(pickle.dumps("k=" + SecretStr("1234", masked="***")))
    assert (restored, restored.unsafe) == ("k=***", "k=1234")
    assert restored.atomic_secrets == {("1234", "***")}


def test_secret_list():
    cmd = SecretList(["tool", "--key", "k?" + SecretStr("1234", masked="***")])
    assert " ".join(cmd) == "tool --key k?***"
    assert cmd.unsafe == ["tool", "--key", "k?1234"]


def test_secret_list_masks_command_in_subprocess_errors():
    cmd = SecretList([sys.executable, "-c", "raise SystemExit(3)", SecretStr("1234", masked="***")])
    with pytest.raises(subprocess.CalledProcessError) as e:
        subprocess.run(cmd.unsafe, check=True)
    assert str(e.value) == f"Command '{[*cmd[:3], '***']}' returned non-zero exit status 3."


def test_secret_list_redact():
    cmd = SecretList(["tool", SecretStr(",").join(["CMS", "k?" + SecretStr("1234", masked="***")])])
    assert cmd.redact("cannot open k?1234: denied") == "cannot open k?***: denied"
