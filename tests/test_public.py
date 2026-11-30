"""Public smoke tests for NATS JWT chain validation."""

from __future__ import annotations

import base64
import json

from natsjwt import (
    check_time_window,
    decode_jwt,
    parse_permissions,
    subject_allowed,
    verify_chain,
)

OP = "ODEFOPERATOR"
ACC = "ADEFACCOUNT"
USR = "UDEFUSER"


def seg(payload):
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def token(claims):
    return f"{seg({'typ': 'JWT'})}.{seg(claims)}.{seg({'sig': 'x'})}"


def claims(iss, sub, *, nats=None, nbf=900, exp=1100):
    value = {"iss": iss, "sub": sub, "nbf": nbf, "exp": exp}
    if nats is not None:
        value["nats"] = nats
    return value


def policy(**overrides):
    value = {
        "now": 1000,
        "skew": 5,
        "operators": [OP],
        "subject": "orders.new",
        "action": "pub",
    }
    value.update(overrides)
    return value


def chain(user_iss=ACC, account_iss=OP, operator_sub=OP, nats=None):
    return (
        token(claims(user_iss, USR, nats=nats)),
        token(claims(account_iss, ACC)),
        token(claims(operator_sub, operator_sub)),
    )


def test_unpadded_segments_decode():
    raw = token(claims(ACC, USR))
    decoded = decode_jwt(raw)

    assert decoded["claims"]["iss"] == ACC
    assert decoded["claims"]["sub"] == USR


def test_deny_beats_allow():
    permissions = parse_permissions(
        {"pub": {"allow": ["orders.>"], "deny": ["orders.secret"]}}
    )

    assert subject_allowed("orders.new", permissions, "pub") is True
    assert subject_allowed("orders.secret", permissions, "pub") is False


def test_wildcards_stay_inside_their_tokens():
    permissions = parse_permissions({"pub": {"allow": ["orders.>", "events.*"]}})

    assert subject_allowed("orders.new", permissions, "pub") is True
    assert subject_allowed("orders", permissions, "pub") is False
    assert subject_allowed("events.alert", permissions, "pub") is True
    assert subject_allowed("events.alert.eu", permissions, "pub") is False


def test_expiry_instant_is_outside_the_window():
    window = check_time_window({"nbf": 900, "exp": 1000}, 1000)

    assert window["ok"] is False
    assert window["reason"] == "time"


def test_user_must_be_issued_by_its_account():
    user, account, operator = chain(user_iss="ADEFOTHER")
    result = verify_chain(user, account, operator, policy())

    assert result["ok"] is False
    assert result["reason"] == "issuer"