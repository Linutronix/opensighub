# SPDX-FileCopyrightText: 2026 Linutronix GmbH
#
# SPDX-License-Identifier: 0BSD

import pytest

from opensighub.cache import CertCache


@pytest.mark.integration
def test_cert_from_token(softhsm_shared):
    with CertCache() as cc, open(cc["pkcs11:token=SoftHSM;object=habCA1;type=public"]) as f:
        assert len(f.read()) > 0


def test_cert_from_file(tmp_path):
    cert_file = tmp_path / "cert.pem"
    cert_file.write_text("dummy cert content")
    with CertCache() as cc, open(cc[str(cert_file)]) as f:
        assert len(f.read()) > 0
