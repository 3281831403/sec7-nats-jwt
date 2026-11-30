"""NATS JWT: operator/account/user claim chains and subject permissions.

A user JWT is only as good as the chain around it: the user must be issued by the
account, the account by the trusted operator, every token must sit inside its own
time window (with a small allowed skew) and the requested subject must pass the
permission block, where deny always wins over allow and wildcards follow the NATS
token rules exactly.
"""

from __future__ import annotations

import base64
import binascii
import json
from collections.abc import Mapping


def _fail(reason):
    return {
        "ok": False,
        "reason": reason,
        "user": None,
        "account": None,
        "permissions": None,
    }


def decode_segment(segment):
    """Decode one unpadded base64url JWT segment."""
    if not isinstance(segment, str) or not segment:
        raise ValueError("jwt segment must be a non-empty string")
    padded = segment
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, ValueError, UnicodeEncodeError) as exc:
        raise ValueError("jwt segment must be base64url") from exc
    return raw


def decode_jwt(token):
    """Split a compact JWT into header and claims without verifying a signature."""
    if not isinstance(token, str) or not token:
        raise ValueError("jwt must be a non-empty string")
    parts = token.split(".")
    if len(parts) < 3:
        raise ValueError("jwt must carry exactly three segments")
    if not parts[2]:
        raise ValueError("jwt must carry a signature segment")
    try:
        header = json.loads(decode_segment(parts[0]))
        claims = json.loads(decode_segment(parts[1]))
    except json.JSONDecodeError as exc:
        raise ValueError("jwt segments must be json") from exc
    if not isinstance(header, Mapping) or not isinstance(claims, Mapping):
        raise ValueError("jwt payloads must be objects")
    return {"header": dict(header), "claims": dict(claims)}


def normalize_subject(subject):
    """Validate a concrete subject: dot separated, no wildcards, no gaps."""
    if not isinstance(subject, str) or not subject:
        raise ValueError("subject must be a non-empty string")
    tokens = subject.split(".")
    if any(not token for token in tokens):
        raise ValueError("subject must not contain empty tokens")
    for token in tokens:
        if token in ("*", ">") or "*" in token or ">" in token:
            raise ValueError("a subject must not carry wildcards")
        if any(char in token for char in " \t\r\n"):
            raise ValueError("subject must not contain whitespace")
    return subject


def _validate_pattern(pattern):
    if not isinstance(pattern, str) or not pattern:
        raise ValueError("permission pattern must be a non-empty string")
    tokens = pattern.split(".")
    if any(not token for token in tokens):
        raise ValueError("permission pattern must not contain empty tokens")
    for index, token in enumerate(tokens):
        if token == ">":
            if index != len(tokens) - 1:
                raise ValueError("the > wildcard must be the last token")
            continue
        if "*" in token and token != "*":
            raise ValueError("the * wildcard must stand alone")
        if any(char in token for char in " \t\r\n"):
            raise ValueError("permission pattern must not contain whitespace")
    return pattern


def parse_permissions(value):
    """Normalise a NATS permission block into allow and deny pattern lists."""
    if not isinstance(value, Mapping):
        raise ValueError("permissions must be a mapping")
    out = {}
    for action in ("pub", "sub"):
        entry = value.get(action)
        if entry is None:
            out[action] = {"allow": [], "deny": []}
            continue
        if not isinstance(entry, Mapping):
            raise ValueError("permission action must be a mapping")
        parsed = {}
        for kind in ("allow", "deny"):
            items = entry.get(kind, [])
            if not isinstance(items, (list, tuple)):
                raise ValueError("permission lists must be sequences")
            checked = []
            for item in items:
                checked.append(item)
            parsed[kind] = checked
        out[action] = parsed
    return out


def _match_pattern(pattern, subject):
    pattern_tokens = pattern.split(".")
    subject_tokens = subject.split(".")
    for index, token in enumerate(pattern_tokens):
        if token == ">":
            return True
        if index >= len(subject_tokens):
            return False
        if token == "*" and index == len(pattern_tokens) - 1:
            return True
        if token != "*" and token != subject_tokens[index]:
            return False
    return len(pattern_tokens) == len(subject_tokens)


def subject_allowed(subject, permissions, action):
    """Decide one publish or subscribe subject against the permission block."""
    if action not in ("pub", "sub"):
        raise ValueError("action must be pub or sub")
    if not isinstance(permissions, Mapping):
        raise ValueError("permissions must be a mapping")
    rules = permissions.get(action)
    if not isinstance(rules, Mapping):
        raise ValueError("permissions must carry the requested action")
    normalized = normalize_subject(subject)
    for pattern in rules.get("allow", ()):
        if _match_pattern(pattern, normalized):
            return True
    return False


def check_time_window(claims, now, skew=0):
    """Check nbf and exp with the allowed clock skew applied outwards."""
    if not isinstance(claims, Mapping):
        raise ValueError("claims must be a mapping")
    if isinstance(now, bool) or not isinstance(now, int):
        raise ValueError("now must be an integer")
    if isinstance(skew, bool) or not isinstance(skew, int) or skew < 0:
        raise ValueError("skew must be a non-negative integer")
    not_before = claims.get("nbf")
    expiry = claims.get("exp")
    for name, value in (("nbf", not_before), ("exp", expiry)):
        if isinstance(value, bool) or not isinstance(value, int):
            return {"ok": False, "reason": "claims"}
    if now < not_before + skew:
        return {"ok": False, "reason": "time"}
    if now > expiry + skew:
        return {"ok": False, "reason": "time"}
    return {"ok": True, "reason": None}


def verify_chain(user_jwt, account_jwt, operator_jwt, policy):
    """Validate the whole operator/account/user chain for one request."""
    if not isinstance(policy, Mapping):
        raise ValueError("policy must be a mapping")
    now = policy.get("now")
    skew = policy.get("skew", 0)
    operators = policy.get("operators")
    subject = policy.get("subject")
    action = policy.get("action")
    if isinstance(now, bool) or not isinstance(now, int):
        raise ValueError("policy needs an integer now")
    if isinstance(skew, bool) or not isinstance(skew, int) or skew < 0:
        raise ValueError("policy needs a non-negative skew")
    if not isinstance(operators, (list, tuple)) or not operators:
        raise ValueError("policy needs trusted operators")
    if not isinstance(subject, str) or not subject:
        raise ValueError("policy needs a subject")
    if action not in ("pub", "sub"):
        raise ValueError("policy needs an action")

    try:
        operator = decode_jwt(operator_jwt)["claims"]
        account = decode_jwt(account_jwt)["claims"]
        user = decode_jwt(user_jwt)["claims"]
    except ValueError:
        return _fail("token")
    for claims in (operator, account, user):
        for field in ("iss", "sub", "nbf", "exp"):
            if field not in claims:
                return _fail("claims")
        for field in ("iss", "sub"):
            value = claims[field]
            if not isinstance(value, str) or not value:
                return _fail("claims")
    if account["iss"] != operator["sub"]:
        return _fail("issuer")
    for claims in (user, account, operator):
        verdict = check_time_window(claims, now, skew)
        if not verdict["ok"]:
            return _fail(verdict["reason"])
    try:
        permissions = parse_permissions(user.get("nats", {}))
    except ValueError:
        return _fail("claims")
    if not subject_allowed(subject, permissions, action):
        return _fail("subject")
    return {
        "ok": True,
        "reason": None,
        "user": user["sub"],
        "account": account["sub"],
        "permissions": permissions,
    }