# SPDX-FileCopyrightText: 2026 Linutronix GmbH
#
# SPDX-License-Identifier: GPL-3.0-or-later

import contextlib
import tempfile
from collections.abc import MutableMapping, Sequence
from contextlib import AbstractContextManager
from dataclasses import replace
from multiprocessing.managers import SyncManager
from pathlib import Path

from opensighub.tools import P11Kit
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

    def certificate_bundle(self, key_uris: Sequence[Pkcs11Uri]) -> Path:
        """Concatenate the certificates of the keys into one PEM file."""
        assert self.export_dir
        with tempfile.NamedTemporaryFile(
            "w", delete=False, dir=self.export_dir.name, suffix=".pem"
        ) as bundle:
            bundle.write("".join(self.certificate(uri).read_text() for uri in key_uris))
        return Path(bundle.name)

    def exported_from_pkcs11(self, uri: Pkcs11Uri) -> Path:
        assert self.export_dir
        with self.lock:
            if str(uri) not in self.exported:
                raise_if_tool_missing("p11-kit")
                with tempfile.NamedTemporaryFile(
                    delete=False, dir=self.export_dir.name, suffix=".pem"
                ) as tmp_file:
                    tmp_file.write(P11Kit.export_object(uri))
                self.exported[str(uri)] = Path(tmp_file.name)
            return self.exported[str(uri)]
