"""Public interface for the sec11-passkey-aaguid exercise."""

from .registry import (
    STAGES,
    complete_registration,
    evaluate_policy,
    attestation_profile,
    parse_auth_data,
    registry_entry,
    verify_attestation,
)

__all__ = [
    "STAGES",
    "complete_registration",
    "evaluate_policy",
    "attestation_profile",
    "parse_auth_data",
    "registry_entry",
    "verify_attestation",
]
