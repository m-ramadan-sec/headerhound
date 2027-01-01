import json
import ssl

import pytest

from headerhound import tls as tls_module
from headerhound.analyzer import assess
from headerhound.reports import load_reports


def _tls(headers=None, **kwargs):
    return assess(
        target="https://example.test/",
        final_url="https://example.test/",
        status_code=200,
        headers=headers or {},
        redirects=(),
        **kwargs,
    )


def _codes(result) -> set[str]:
    return {finding.code for finding in result.findings}


def test_inspect_tls_reports_verified_certificate(monkeypatch) -> None:
    monkeypatch.setattr(tls_module, "resolve_public_records", lambda *a, **k: [])
    assert tls_module.inspect_tls("http://example.test/") == {
        "available": False,
        "applicable": False,
    }
    certificate = {
        "subject": ((("commonName", "example.test"),), (("organizationName", "Fixture"),)),
        "issuer": ((("commonName", "Test CA"),),),
        "notBefore": "Jan  1 00:00:00 2026 GMT",
        "notAfter": "Dec 31 00:00:00 2099 GMT",
        "subjectAltName": (("DNS", "example.test"), ("IP Address", "127.0.0.1")),
    }
    monkeypatch.setattr(
        tls_module, "_handshake", lambda *a, **k: ("TLSv1.3", "TLS_AES_256_GCM_SHA384", certificate)
    )
    result = tls_module.inspect_tls("https://example.test/")
    assert result["available"] is True
    assert result["verified"] is True
    assert result["protocol"] == "TLSv1.3"
    assert result["cipher"] == "TLS_AES_256_GCM_SHA384"
    cert = result["certificate"]
    assert isinstance(cert, dict)
    assert cert["subject"] == "commonName=example.test, organizationName=Fixture"
    assert cert["san"] == ["example.test", "127.0.0.1"]
    assert isinstance(cert["days_remaining"], int) and cert["days_remaining"] > 0


def test_inspect_tls_handles_verification_failure_and_skipped_verification(monkeypatch) -> None:
    monkeypatch.setattr(tls_module, "resolve_public_records", lambda *a, **k: [])

    def fail(*args, **kwargs):
        raise ssl.SSLCertVerificationError("bad certificate")

    monkeypatch.setattr(tls_module, "_handshake", fail)
    result = tls_module.inspect_tls("https://example.test/")
    assert result["available"] is False
    assert result["verified"] is False
    assert result["verification_error"] == "certificate verification failed"
    assert {"TLS_CERTIFICATE_INVALID"} <= _codes(_tls(tls=result))

    def unavailable(*args, **kwargs):
        raise OSError("refused")

    monkeypatch.setattr(tls_module, "_handshake", unavailable)
    result = tls_module.inspect_tls("https://example.test/")
    assert result["available"] is False
    assert result["error"] == "TLS handshake failed."
    assert {"TLS_INSPECTION_FAILED"} <= _codes(_tls(tls=result))
    result = tls_module.inspect_tls("https://example.test/", verify_tls=False)
    assert result["available"] is False
    assert result["verification_skipped"] is True
    assert result["error"] == "TLS handshake failed."


def test_inspect_tls_insecure_capture_and_handshake_helper(monkeypatch) -> None:
    monkeypatch.setattr(tls_module, "resolve_public_records", lambda *a, **k: [])
    monkeypatch.setattr(tls_module, "_handshake", lambda *a, **k: ("TLSv1.2", "ECDHE", {}))
    result = tls_module.inspect_tls("https://example.test/", verify_tls=False)
    assert result["available"] is True
    assert result["verification_skipped"] is True
    assert result["verified"] is False
    assert result["certificate"] is None
    assert result["protocol"] == "TLSv1.2"

    class FakeWrapped:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def version(self):
            return "TLSv1.3"

        def cipher(self):
            return ("TLS_AES", "TLSv1.3", 256)

        def getpeercert(self):
            return {"notAfter": "not-a-date", "subject": ()}

    class FakeSocket:
        def __init__(self):
            self.closed = False

        def settimeout(self, value):
            pass

        def connect(self, address):
            pass

        def close(self):
            self.closed = True

    class FakeContext:
        def wrap_socket(self, sock, server_hostname=None):
            return FakeWrapped()

    sock = FakeSocket()
    monkeypatch.setattr(tls_module.socket, "socket", lambda *a: sock)
    monkeypatch.undo()
    monkeypatch.setattr(tls_module.socket, "socket", lambda *a: sock)
    version, cipher, result = tls_module._handshake(
        [(2, 1, 6, "", ("127.0.0.1", 443))],
        "example.test",
        1.0,
        FakeContext(),  # type: ignore[arg-type]
    )
    assert version == "TLSv1.3"
    assert cipher == "TLS_AES"
    assert result == {"notAfter": "not-a-date", "subject": ()}
    assert not sock.closed


def test_tls_findings_and_roundtrip(tmp_path) -> None:
    base = {
        "available": True,
        "applicable": True,
        "verified": True,
        "verification_skipped": False,
        "protocol": "TLSv1",
        "cipher": "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        "certificate": {"subject": "CN=example.test", "issuer": "CN=CA", "san": []},
    }
    weak = _tls(tls=base)
    assert "TLS_PROTOCOL_WEAK" in _codes(weak)
    expired = _tls(tls={**base, "protocol": "TLSv1.3", "certificate": {"days_remaining": -2}})
    assert "TLS_CERTIFICATE_EXPIRED" in _codes(expired)
    expiring = _tls(tls={**base, "protocol": "TLSv1.3", "certificate": {"days_remaining": 10}})
    assert "TLS_CERTIFICATE_EXPIRING" in _codes(expiring)
    healthy = _tls(tls={**base, "protocol": "TLSv1.3", "certificate": {"days_remaining": 100}})
    assert not {
        "TLS_PROTOCOL_WEAK",
        "TLS_CERTIFICATE_EXPIRED",
        "TLS_CERTIFICATE_EXPIRING",
    } & _codes(healthy)
    assert not {"TLS_INSPECTION_FAILED"} & _codes(_tls(tls={"applicable": False}))

    result = _tls(
        tls={**base, "protocol": "TLSv1.3", "certificate": {"days_remaining": 100}},
    )
    path = tmp_path / "tls-report.json"
    path.write_text(json.dumps(result.to_dict()))
    assert load_reports(str(path)) == [result]
    data = result.to_dict()
    data["transport"]["tls"]["bad"] = "value"
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError):
        load_reports(str(path))
    data = result.to_dict()
    data["transport"]["tls"]["certificate"]["san"] = ["ok", 4]
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError):
        load_reports(str(path))
