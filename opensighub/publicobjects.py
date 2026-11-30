# SPDX-FileCopyrightText: 2026 Linutronix GmbH
#
# SPDX-License-Identifier: GPL-3.0-or-later

import contextlib
import subprocess
import tempfile
from collections.abc import MutableMapping
from contextlib import AbstractContextManager
from dataclasses import replace
from multiprocessing.managers import SyncManager
from pathlib import Path

from opensighub.util import OpensighubError, Pkcs11ObjectType, Pkcs11Uri, raise_if_tool_missing


class PublicObjectCache:
    """Public objects of tokens, certificates and public keys, exported to files once
    per run. Files given instead of PKCS#11 URIs are passed through."""

    def __init__(
        self,
        exported: MutableMapping[str, Path] | None = None,
        lock: AbstractContextManager | None = None,
    ):
        self.export_dir: tempfile.TemporaryDirectory | None = None
        self.exported = {} if exported is None else exported
        self.lock = lock or contextlib.nullcontext()

    @classmethod
    def shared(cls, manager: SyncManager) -> "PublicObjectCache":
        return cls(manager.dict(), manager.Lock())

    def __enter__(self):
        self.export_dir = tempfile.TemporaryDirectory()
        return self

    def __exit__(self, _exc_type, _exc_val, _exc_tb):
        if self.export_dir:
            self.export_dir.cleanup()

    def __getitem__(self, ref: str | Pkcs11Uri) -> Path:
        if isinstance(ref, Pkcs11Uri):
            return self.exported_from_pkcs11(ref)
        if not ref.lower().startswith("pkcs11:"):
            return Path(ref)
        try:
            uri = Pkcs11Uri.try_parse(ref)
        except ValueError as e:
            raise OpensighubError(f"Invalid PKCS#11 URI '{ref}': {e}") from e
        return self.exported_from_pkcs11(uri)

    def certificate(self, key_uri: Pkcs11Uri) -> Path:
        return self.exported_from_pkcs11(replace(key_uri, type=Pkcs11ObjectType.CERT))

    def public_key(self, key_uri: Pkcs11Uri) -> Path:
        return self.exported_from_pkcs11(replace(key_uri, type=Pkcs11ObjectType.PUBLIC))

    def exported_from_pkcs11(self, uri: Pkcs11Uri) -> Path:
        assert self.export_dir
        with self.lock:
            if str(uri) not in self.exported:
                raise_if_tool_missing("p11tool")
                with tempfile.NamedTemporaryFile(
                    delete=False, dir=self.export_dir.name, suffix=".pem"
                ) as tmp_file:
                    tmp_path = tmp_file.name
                subprocess.check_call(["p11tool", "--export", str(uri), "--outfile", tmp_path])
                self.exported[str(uri)] = Path(tmp_path)
            return self.exported[str(uri)]
