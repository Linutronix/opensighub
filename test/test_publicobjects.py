# SPDX-FileCopyrightText: 2026 Linutronix GmbH
#
# SPDX-License-Identifier: 0BSD

import pytest

from opensighub.publicobjects import PublicObjectCache
from opensighub.util import Pkcs11Uri


@pytest.mark.integration
def test_public_object_cache_from_token(softhsm_shared):
    with PublicObjectCache() as cache:
        cert = cache.certificate(Pkcs11Uri(token="SoftHSM", object="habSRK1CA"))
        pubkey = cache.public_key(Pkcs11Uri(token="SoftHSM", object="habCA1"))
        assert b"BEGIN CERTIFICATE" in cert.read_bytes()
        assert b"BEGIN PUBLIC KEY" in pubkey.read_bytes()


def test_public_object_cache_from_file(tmp_path):
    cert_file = tmp_path / "cert.pem"
    cert_file.write_text("dummy cert content")
    with PublicObjectCache() as cache, open(cache[str(cert_file)]) as f:
        assert len(f.read()) > 0
