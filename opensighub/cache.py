# SPDX-FileCopyrightText: 2026 Linutronix GmbH
#
# SPDX-License-Identifier: GPL-3.0-or-later

import subprocess
import tempfile
from collections.abc import MutableMapping
from contextlib import AbstractContextManager
from pathlib import Path

from opensighub.util import OpensighubError, Pkcs11Uri, raise_if_tool_missing


class CertCache:
    """Pass-through certs in filesystem and temporarily export public key
    certificates from PKCS#11 to filesystem"""

    def __init__(
        self, cert_dict: MutableMapping[tuple[bytes | None, str | None], Path] | None = None
    ):
        self.cert_pool: tempfile.TemporaryDirectory | None = None
        self.by_pkcs11_id_label = {} if cert_dict is None else cert_dict

    def __enter__(self):
        self.cert_pool = tempfile.TemporaryDirectory()
        return self

    def __getitem__(self, uri: str | Pkcs11Uri) -> Path:
        assert self.cert_pool
        if isinstance(uri, Pkcs11Uri):
            return self.exported_from_pkcs11(uri)
        if not uri.lower().startswith("pkcs11:"):
            return Path(uri)
        try:
            pkcs11uri = Pkcs11Uri.try_parse(uri)
        except ValueError as e:
            raise OpensighubError(f"Invalid PKCS#11 URI '{uri}': {e}") from e
        return self.exported_from_pkcs11(pkcs11uri)

    def __exit__(self, _exc_type, _exc_val, _exc_tb):
        if self.cert_pool:
            self.cert_pool.cleanup()

    def exported_from_pkcs11(self, pkcs11uri: Pkcs11Uri) -> Path:
        assert self.cert_pool
        pkcs11uri_id = (pkcs11uri.id, pkcs11uri.object)
        if pkcs11uri_id not in self.by_pkcs11_id_label:
            raise_if_tool_missing("p11tool")
            with tempfile.NamedTemporaryFile(
                delete=False, dir=self.cert_pool.name, suffix=".pem"
            ) as tmp_file:
                tmp_path = tmp_file.name
            subprocess.check_call(["p11tool", "--export", str(pkcs11uri), "--outfile", tmp_path])
            self.by_pkcs11_id_label[pkcs11uri_id] = Path(tmp_path)
        return self.by_pkcs11_id_label[pkcs11uri_id]


class MultiprocessingCertCache(CertCache):
    """A synchronized CertCache where many processes export certificates concurrently."""

    def __init__(
        self,
        shared_cert_dict: MutableMapping[tuple[bytes | None, str | None], Path],
        lock: AbstractContextManager,
    ):
        super().__init__(shared_cert_dict)
        self.shared_cert_dict_lock = lock

    def exported_from_pkcs11(self, pkcs11uri: Pkcs11Uri) -> Path:
        with self.shared_cert_dict_lock:
            return super().exported_from_pkcs11(pkcs11uri)
