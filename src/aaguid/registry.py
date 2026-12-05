"""AAGUID aware WebAuthn registration policy.

Registration auth data arrives as unpadded standard base64 and carries the
relying party hash, the flags byte, the signature counter, the authenticator
AAGUID and the credential identifier.  The flags byte must carry user presence
and attested credential data.  The AAGUID registry is keyed by thirty two
lowercase hex characters; an unknown or uppercase identifier is refused and
never falls back to a default entry.  Retired authenticators need user
verification, revoked ones are refused outright, and platform authenticators
must report a positive signature counter.  The attestation statement is
``<fmt>:<alg>:<sig>`` where ``sig`` is the first thirty two lowercase hex
characters of SHA-256 over the attestation key, the AAGUID, the credential
identifier and the format.  A registration walks parse, metadata, attestation,
policy and issue; a refusal keeps the stage list at the stages already walked
and hands back no credential key.
"""

from __future__ import annotations

import base64
import binascii
import hashlib

ERROR = "invalid registration"
STAGES = ("parse", "metadata", "attestation", "policy", "issue")
HEX = "0123456789abcdef"
B64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
ATTESTATION_KEY = "aaguid-registry"
ALLOWED_VENDORS = ("Acme", "Northwind")
FLAG_UP = 0x01
FLAG_UV = 0x04
FLAG_AT = 0x40
MIN_CRED = 16
MAX_CRED = 1024
REGISTRY = {
    "0a1b2c3d4e5f60718293a4b5c6d7e8f9": {
        "vendor": "Acme",
        "model": "KeyOne",
        "kind": "cross-platform",
        "status": "active",
        "formats": ("packed", "none"),
    },
    "1f2e3d4c5b6a79880716253443526170": {
        "vendor": "Acme",
        "model": "TouchPro",
        "kind": "platform",
        "status": "active",
        "formats": ("packed",),
    },
    "2b3c4d5e6f708192a3b4c5d6e7f80910": {
        "vendor": "Northwind",
        "model": "LegacyU2F",
        "kind": "cross-platform",
        "status": "retired",
        "formats": ("packed",),
    },
    "3c4d5e6f708192a3b4c5d6e7f8091021": {
        "vendor": "Northwind",
        "model": "Compromised",
        "kind": "platform",
        "status": "revoked",
        "formats": ("packed",),
    },
    "4d5e6f708192a3b4c5d6e7f809102132": {
        "vendor": "Contoso",
        "model": "Bridge",
        "kind": "cross-platform",
        "status": "active",
        "formats": ("packed",),
    },
}


def _hex32(value):
    text = str(value)
    if len(text) != 32 or any(char not in HEX for char in text):
        raise ValueError(ERROR)
    return text


def _unb64(text):
    cleaned = str(text)
    if not cleaned or "=" in cleaned or len(cleaned) % 4 == 1:
        raise ValueError(ERROR)
    if any(char not in B64_CHARS for char in cleaned):
        raise ValueError(ERROR)
    try:
        raw = base64.b64decode(cleaned + "=" * (-len(cleaned) % 4), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(ERROR) from exc
    return raw


def registry_entry(aaguid):
    """Look one authenticator up, refusing anything but lowercase hex."""
    text = _hex32(aaguid)
    entry = REGISTRY.get(text)
    if entry is None:
        raise ValueError(ERROR)
    return {
        "aaguid": text,
        "vendor": entry["vendor"],
        "model": entry["model"],
        "kind": entry["kind"],
        "status": entry["status"],
        "formats": list(entry["formats"]),
    }


def parse_auth_data(auth_data):
    """Split the registration auth data into its fields."""
    raw = _unb64(str(auth_data))
    if len(raw) < 55:
        raise ValueError(ERROR)
    flags = raw[32]
    if not (flags & FLAG_UP and flags & FLAG_AT):
        raise ValueError(ERROR)
    sign_count = int.from_bytes(raw[33:37], "big")
    aaguid = raw[37:53].hex()
    length = int.from_bytes(raw[53:55], "big")
    if length < MIN_CRED or length > MAX_CRED:
        raise ValueError(ERROR)
    credential_id = raw[55 : 55 + length]
    if len(credential_id) != length:
        raise ValueError(ERROR)
    return {
        "aaguid": aaguid,
        "flags": flags,
        "up": bool(flags & FLAG_UP),
        "uv": bool(flags & FLAG_UV),
        "sign_count": sign_count,
        "credential_id": credential_id.hex(),
    }


def attestation_profile(aaguid):
    """Report what the registry says about this authenticator."""
    entry = registry_entry(aaguid)
    return {
        "aaguid": entry["aaguid"],
        "vendor": entry["vendor"],
        "model": entry["model"],
        "kind": entry["kind"],
        "formats": entry["formats"],
        "uv_required": entry["kind"] == "platform",
    }


def _attestation_digest(aaguid, credential_id, fmt):
    material = "|".join((ATTESTATION_KEY, aaguid, credential_id, fmt))
    return hashlib.sha256(material.encode("ascii")).hexdigest()[:32]


def verify_attestation(state, statement):
    """Check the attestation statement against the parsed auth data."""
    result = {"state": "rejected", "reason": ""}
    parts = str(statement).split(":")
    if len(parts) != 3:
        result["reason"] = "malformed_statement"
        return result
    fmt, alg, sig = parts
    if fmt not in ("packed", "none") or alg not in ("ES256", "RS256"):
        result["reason"] = "malformed_statement"
        return result
    if fmt not in state["formats"]:
        result["reason"] = "attestation_format_unsupported"
        return result
    if len(sig) != 32 or any(char not in HEX for char in sig):
        result["reason"] = "attestation_signature_mismatch"
        return result
    if sig != _attestation_digest(state["aaguid"], state["credential_id"], fmt):
        result["reason"] = "attestation_signature_mismatch"
        return result
    result["state"] = "ok"
    return result


def evaluate_policy(state, uv=None):
    """Decide whether the authenticator may be enrolled."""
    status = state["status"]
    verified = bool(state.get("uv") if uv is None else uv)
    if status == "revoked":
        return {"decision": "deny", "reason": "authenticator_revoked"}
    if state["vendor"] not in ALLOWED_VENDORS:
        return {"decision": "deny", "reason": "vendor_not_allowed"}
    if state["kind"] == "platform" and int(state["sign_count"]) <= 0:
        return {"decision": "deny", "reason": "sign_count_required"}
    if state["kind"] == "platform" and not verified:
        return {"decision": "deny", "reason": "user_verification_required"}
    if status == "retired" and not verified:
        return {"decision": "deny", "reason": "user_verification_required"}
    return {"decision": "allow", "reason": ""}


def _reject(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    result["aaguid"] = ""
    result["vendor"] = ""
    result["credential_id"] = ""
    result["key"] = ""
    return result


def complete_registration(auth_data, statement, uv=False):
    """Walk parse, metadata, attestation, policy and issue."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "aaguid": "",
        "vendor": "",
        "credential_id": "",
        "key": "",
    }
    try:
        parsed = parse_auth_data(auth_data)
    except (TypeError, ValueError):
        return _reject(result, "parse", "malformed_auth_data")
    try:
        entry = registry_entry(parsed["aaguid"])
    except (TypeError, ValueError):
        return _reject(result, "metadata", "unknown_authenticator")
    profile = attestation_profile(parsed["aaguid"])
    state = dict(parsed)
    state.update(entry)
    state.update(profile)
    verdict = verify_attestation(state, statement)
    if verdict["state"] != "ok":
        return _reject(result, "attestation", verdict["reason"])
    decision = evaluate_policy(state, uv=uv)
    if decision["decision"] != "allow":
        return _reject(result, "policy", decision["reason"])
    key = hashlib.sha256(
        "|".join(
            (state["aaguid"], state["credential_id"], str(state["sign_count"]))
        ).encode("ascii")
    ).hexdigest()[:32]
    result.update(
        state="accepted",
        stage="issue",
        stages=list(STAGES),
        key=key,
        aaguid=state["aaguid"],
        vendor=state["vendor"],
        credential_id=state["credential_id"],
    )
    return result
