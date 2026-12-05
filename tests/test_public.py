"""Public smoke tests for the AAGUID aware registration policy."""

from __future__ import annotations

import base64
import hashlib

import pytest

from aaguid import (
    STAGES,
    attestation_profile,
    complete_registration,
    evaluate_policy,
    parse_auth_data,
    registry_entry,
    verify_attestation,
)

KEY = "aaguid-registry"
ACME = "0a1b2c3d4e5f60718293a4b5c6d7e8f9"
PLATFORM = "1f2e3d4c5b6a79880716253443526170"
RETIRED = "2b3c4d5e6f708192a3b4c5d6e7f80910"
REVOKED = "3c4d5e6f708192a3b4c5d6e7f8091021"
CRED = b"credential-id-0001"


def auth_data(aaguid, flags, count, cred, rp=b"r" * 32):
    raw = (
        rp
        + bytes([flags])
        + count.to_bytes(4, "big")
        + bytes.fromhex(aaguid)
        + len(cred).to_bytes(2, "big")
        + cred
    )
    return base64.b64encode(raw).decode("ascii").rstrip("=")


def statement(aaguid, credential_id, fmt="packed"):
    material = "|".join((KEY, aaguid, credential_id, fmt))
    return "%s:ES256:%s" % (fmt, hashlib.sha256(material.encode("ascii")).hexdigest()[:32])


def test_registry_accepts_only_lowercase_known_identifiers() -> None:
    entry = registry_entry(ACME)
    assert entry["vendor"] == "Acme"
    assert entry["kind"] == "cross-platform"
    assert entry["formats"] == ["packed", "none"]
    with pytest.raises(ValueError):
        registry_entry(ACME.upper())
    with pytest.raises(ValueError):
        registry_entry("0" * 32)
    with pytest.raises(ValueError):
        registry_entry("0a1b2c3d4e5f60718293a4b5c6d7e8f")


def test_auth_data_is_strict_about_encoding_flags_and_lengths() -> None:
    good = auth_data(ACME, 0x41, 0, CRED)
    parsed = parse_auth_data(good)
    assert parsed["aaguid"] == ACME
    assert parsed["credential_id"] == CRED.hex()
    assert parsed["up"] is True
    assert parsed["uv"] is False
    with pytest.raises(ValueError):
        parse_auth_data(auth_data(ACME, 0x44, 0, CRED))
    with pytest.raises(ValueError):
        parse_auth_data(good + "==")
    with pytest.raises(ValueError):
        parse_auth_data(auth_data(ACME, 0x41, 0, b"short"))


def test_profile_and_attestation_statement() -> None:
    platform = attestation_profile(PLATFORM)
    assert platform["uv_required"] is True
    assert platform["formats"] == ["packed"]
    cross = attestation_profile(ACME)
    assert cross["uv_required"] is False
    state = {"aaguid": PLATFORM, "credential_id": CRED.hex(), "formats": ["packed"]}
    good = statement(PLATFORM, CRED.hex())
    assert verify_attestation(state, good)["state"] == "ok"
    fmt, alg, sig = good.split(":")
    assert verify_attestation(state, "%s:%s:%s" % (fmt, alg, sig.upper()))["state"] == "rejected"
    assert verify_attestation(state, "%s:%s:%s" % (fmt, alg, sig[:16]))["state"] == "rejected"
    assert verify_attestation(state, "packed:ES512:" + sig)["reason"] == "malformed_statement"
    assert verify_attestation(state, "none:ES256:" + sig)["reason"] == "attestation_format_unsupported"


def test_policy_orders_revocation_vendor_and_counter() -> None:
    base = {
        "aaguid": PLATFORM,
        "vendor": "Acme",
        "kind": "platform",
        "status": "active",
        "sign_count": 3,
    }
    assert evaluate_policy(base, uv=True) == {"decision": "allow", "reason": ""}
    assert evaluate_policy(dict(base, status="revoked"), uv=True)["reason"] == "authenticator_revoked"
    assert evaluate_policy(dict(base, vendor="Contoso"), uv=True)["reason"] == "vendor_not_allowed"
    assert evaluate_policy(dict(base, sign_count=0), uv=True)["reason"] == "sign_count_required"
    assert evaluate_policy(dict(base, kind="cross-platform"), uv=False)["decision"] == "allow"
    assert evaluate_policy(dict(base, status="retired"), uv=True)["decision"] == "allow"
    assert evaluate_policy(dict(base, status="retired"), uv=False)["reason"] == "user_verification_required"


def test_registration_walks_all_stages_and_refuses_cleanly() -> None:
    data = auth_data(PLATFORM, 0x45, 1, CRED)
    good = statement(PLATFORM, CRED.hex())
    done = complete_registration(data, good, uv=True)
    assert done["state"] == "accepted"
    assert done["stage"] == "issue"
    assert done["stages"] == list(STAGES)
    assert done["vendor"] == "Acme"
    assert len(done["key"]) == 32
    assert complete_registration(data, good, uv=True) == done
    broken = complete_registration("not base64", good, uv=True)
    assert broken["state"] == "rejected"
    assert broken["stages"] == ["parse"]
    assert broken["key"] == ""
    no_uv = complete_registration(
        auth_data(PLATFORM, 0x41, 1, CRED), statement(PLATFORM, CRED.hex()), uv=False
    )
    assert no_uv["stage"] == "policy"
    assert no_uv["stages"] == ["parse", "metadata", "attestation", "policy"]
    assert no_uv["reason"] == "user_verification_required"
