"""Certificate signing, grading and badges."""

from .badge import render_badge, render_badge_from_certificate
from .models import (
    GRADE_ORDER,
    UnitGrade,
    build_payload,
    compute_unit_grade,
    overall_grade,
    verify_certificate,
)
from .signer import (
    VerifyResult,
    canonical_json,
    fingerprint_of_public_bytes,
    generate_keypair,
    key_fingerprint,
    load_private_key,
    load_public_key,
    sign_payload,
    verify_envelope,
)

__all__ = [
    "GRADE_ORDER",
    "UnitGrade",
    "VerifyResult",
    "build_payload",
    "canonical_json",
    "compute_unit_grade",
    "fingerprint_of_public_bytes",
    "generate_keypair",
    "key_fingerprint",
    "load_private_key",
    "load_public_key",
    "overall_grade",
    "render_badge",
    "render_badge_from_certificate",
    "sign_payload",
    "verify_certificate",
    "verify_envelope",
]
