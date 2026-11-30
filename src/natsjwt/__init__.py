"""Public interface for the sec7-nats-jwt exercise."""

from .claims import (
    check_time_window,
    decode_jwt,
    decode_segment,
    normalize_subject,
    parse_permissions,
    subject_allowed,
    verify_chain,
)

__all__ = [
    "check_time_window",
    "decode_jwt",
    "decode_segment",
    "normalize_subject",
    "parse_permissions",
    "subject_allowed",
    "verify_chain",
]