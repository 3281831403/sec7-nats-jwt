"""Spec-level verification for natsjwt — not part of the graded suite."""

from __future__ import annotations

import base64
import json

import pytest

from natsjwt import (
    check_time_window,
    decode_jwt,
    decode_segment,
    normalize_subject,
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


def cl(iss, sub, *, nats=None, nbf=900, exp=1100):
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


def chain(user_iss=ACC, account_iss=OP, operator_iss=OP, operator_sub=OP, nats=None):
    return (
        token(cl(user_iss, USR, nats=nats)),
        token(cl(account_iss, ACC)),
        token(cl(operator_iss, operator_sub)),
    )


def trust_chain():
    """A fully valid chain under a second, untrusted operator OP2."""
    nats = {"pub": {"allow": ["orders.>"]}}
    return (
        token(cl(ACC, USR, nats=nats)),
        token(cl("OP2", ACC)),
        token(cl("OP2", "OP2")),
    )


# ---------- token format ----------

def test_segment_padding_restored_by_length():
    for length in (1, 2, 3, 4):
        raw = b"a" * length
        s = base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
        assert decode_segment(s) == raw


def test_illegal_base64_chars_rejected():
    # padding restored, but '!' is not in the alphabet
    with pytest.raises(ValueError):
        decode_segment("YW!")
    with pytest.raises(ValueError):
        decode_segment("a b")


def test_segment_count_must_be_three():
    good = token(cl(ACC, USR))
    with pytest.raises(ValueError):
        decode_jwt(good + ".extra")
    with pytest.raises(ValueError):
        decode_jwt(good.rsplit(".", 1)[0])


def test_empty_signature_rejected():
    with pytest.raises(ValueError):
        decode_jwt(f"{seg({'a': 1})}.{seg({'b': 2})}.")


def test_non_json_and_non_object_payloads_rejected():
    def raw_token(h, p):
        return f"{seg(h)}.{seg(p)}.{seg({'s': 1})}"

    # valid base64url but not JSON
    bad = base64.urlsafe_b64encode(b"not json").rstrip(b"=").decode()
    with pytest.raises(ValueError):
        decode_jwt(f"{bad}.{bad}.{bad}")
    with pytest.raises(ValueError):
        decode_jwt(raw_token([1, 2], {"a": 1}))
    with pytest.raises(ValueError):
        decode_jwt(raw_token({"a": 1}, [1, 2]))
    with pytest.raises(ValueError):
        decode_jwt(raw_token("x", "y"))


# ---------- subjects and patterns ----------

@pytest.mark.parametrize("bad", ["", ".a", "a.", "a..b", "a b", "a\tb", "a.*", "a.>", "*", ">", "a.b*"])
def test_bad_concrete_subjects(bad):
    with pytest.raises(ValueError):
        normalize_subject(bad)


def test_vertical_tab_and_other_whitespace_rejected():
    with pytest.raises(ValueError):
        normalize_subject("a.\x0bb")
    with pytest.raises(ValueError):
        parse_permissions({"pub": {"allow": ["a.\x0bb"]}})


def test_pattern_validation():
    with pytest.raises(ValueError):
        parse_permissions({"pub": {"allow": ["a.>.b"]}})  # > not last
    with pytest.raises(ValueError):
        parse_permissions({"pub": {"allow": ["a>"]}})      # > not standalone
    with pytest.raises(ValueError):
        parse_permissions({"pub": {"allow": ["a*.b"]}})    # * not standalone
    with pytest.raises(ValueError):
        parse_permissions({"pub": {"allow": [".b"]}})      # empty token
    with pytest.raises(ValueError):
        parse_permissions({"pub": {"allow": [123]}})       # non-string
    with pytest.raises(ValueError):
        parse_permissions({"pub": {"deny": [None]}})
    with pytest.raises(ValueError):
        parse_permissions({"pub": {"allow": "orders.x"}})  # not a list
    with pytest.raises(ValueError):
        parse_permissions({"pub": "x"})
    parse_permissions({"pub": {"allow": ["*", "a.*", "a.>"], "deny": []}})


def test_defaults_are_empty_lists_and_allow_empty_denies_all():
    perms = parse_permissions({})
    assert perms == {"pub": {"allow": [], "deny": []}, "sub": {"allow": [], "deny": []}}
    assert subject_allowed("a.b", perms, "pub") is False
    assert subject_allowed("a.b", perms, "sub") is False


# ---------- matching semantics ----------

@pytest.mark.parametrize(
    "pattern,subject,expected",
    [
        ("orders", "orders", True),
        ("orders", "orders.new", False),
        ("orders.new", "orders.new", True),
        ("orders.new", "orders.old", False),
        ("orders.*", "orders.new", True),
        ("orders.*", "orders", False),            # * eats exactly one token
        ("orders.*", "orders.new.eu", False),
        ("*", "x", True),
        ("*", "x.y", False),
        ("orders.>", "orders.new", True),
        ("orders.>", "orders.new.eu", True),
        ("orders.>", "orders", False),            # > eats at least one token
        ("a.*.c", "a.b.c", True),
        ("a.*.c", "a.b.d", False),
        ("a.*.c", "a.x.b.c", False),
        ("a.>", "a", False),
        ("a.>", "a.b", True),
    ],
)
def test_pattern_matching_table(pattern, subject, expected):
    perms = parse_permissions({"pub": {"allow": [pattern]}})
    assert subject_allowed(subject, perms, "pub") is expected


def test_deny_checked_first_and_wins():
    perms = parse_permissions(
        {"pub": {"allow": ["orders.>"], "deny": ["orders.secret", "orders.*.hidden"]}}
    )
    assert subject_allowed("orders.new", perms, "pub") is True
    assert subject_allowed("orders.secret", perms, "pub") is False
    assert subject_allowed("orders.x.hidden", perms, "pub") is False
    # deny even beats an exact allow
    perms2 = parse_permissions({"sub": {"allow": ["a.b"], "deny": ["a.>"]}})
    assert subject_allowed("a.b", perms2, "sub") is False


# ---------- time window ----------

def test_nbf_skew_boundaries():
    c = {"nbf": 100, "exp": 200}
    assert check_time_window(c, 94, 5)["ok"] is False
    assert check_time_window(c, 95, 5)["ok"] is True
    assert check_time_window(c, 100, 0)["ok"] is True


def test_exp_skew_boundaries():
    c = {"nbf": 100, "exp": 200}
    assert check_time_window(c, 204, 5)["ok"] is True
    assert check_time_window(c, 205, 5)["ok"] is False  # now == exp + skew -> expired
    assert check_time_window(c, 200, 0)["ok"] is False


def test_bad_time_claims():
    assert check_time_window({"nbf": "x", "exp": 1}, 5)["reason"] == "claims"
    assert check_time_window({"nbf": 1, "exp": True}, 5)["reason"] == "claims"


# ---------- chain stages and ordering ----------

def test_happy_path_returns_identity_and_permissions():
    nats = {"pub": {"allow": ["orders.>"]}}
    u, a, o = chain(nats=nats)
    result = verify_chain(u, a, o, policy())
    assert result["ok"] is True
    assert result["user"] == USR
    assert result["account"] == ACC
    assert result["permissions"]["pub"]["allow"] == ["orders.>"]


def test_decode_failure_short_circuits():
    u, a, o = chain()
    assert verify_chain("not-a-jwt", a, o, policy())["reason"] == "token"


def test_missing_claim_field():
    u = token({"iss": ACC, "sub": USR, "nbf": 900})  # no exp
    _, a, o = chain()
    assert verify_chain(u, a, o, policy())["reason"] == "claims"


def test_user_issuer_mismatch():
    u, a, o = chain(user_iss="OTHER")
    assert verify_chain(u, a, o, policy())["reason"] == "issuer"


def test_account_issuer_mismatch():
    u, a, o = chain(account_iss="OTHER")
    assert verify_chain(u, a, o, policy())["reason"] == "issuer"


def test_operator_must_self_sign():
    u, a, o = chain(operator_iss="OTHER")
    assert verify_chain(u, a, o, policy())["reason"] == "issuer"


def test_operator_must_be_trusted():
    u, a, o = trust_chain()
    assert verify_chain(u, a, o, policy(operators=[OP]))["reason"] == "trust"
    # the same chain passes once OP2 is trusted
    assert verify_chain(u, a, o, policy(operators=["OP2"]))["ok"] is True


def test_issuer_checked_before_trust_and_time():
    # self-signed untrusted operator: issuer links hold, trust fails
    u, a, o = trust_chain()
    assert verify_chain(u, a, o, policy(operators=[OP]))["reason"] == "trust"
    # broken issuer link takes precedence over the trust miss
    u2, a2, o2 = chain(account_iss="OP2")
    assert verify_chain(u2, a2, o2, policy(operators=[OP]))["reason"] == "issuer"


def test_time_checked_before_permissions():
    nats = {"pub": {"allow": ["nope.>"]}}
    u, a, o = chain(nats=nats)
    # expired first
    assert verify_chain(u, a, o, policy(now=5000))["reason"] == "time"
    # not yet valid first
    assert verify_chain(u, a, o, policy(now=10))["reason"] == "time"


def test_every_chain_token_has_its_own_window():
    nats = {"pub": {"allow": ["orders.>"]}}
    u, a, o = chain(nats=nats)
    assert verify_chain(u, a, o, policy())["ok"] is True
    # re-sign account with an expired window
    expired_account = token(cl(OP, ACC, nbf=10, exp=20))
    assert verify_chain(u, expired_account, o, policy())["reason"] == "time"


def test_permission_failure_is_subject_reason():
    u, a, o = chain(nats={"pub": {"allow": ["nope.>"]}})
    assert verify_chain(u, a, o, policy())["reason"] == "subject"


def test_bad_permission_block_is_claims_reason():
    u, a, o = chain(nats={"pub": {"allow": [123]}})
    assert verify_chain(u, a, o, policy())["reason"] == "claims"


def test_sub_and_pub_sides_independent():
    nats = {
        "pub": {"allow": ["orders.>"]},
        "sub": {"allow": ["events.>"], "deny": ["events.secret"]},
    }
    u, a, o = chain(nats=nats)
    assert verify_chain(u, a, o, policy(subject="orders.x", action="pub"))["ok"] is True
    assert verify_chain(u, a, o, policy(subject="events.x", action="sub"))["ok"] is True
    assert verify_chain(u, a, o, policy(subject="events.secret", action="sub"))["ok"] is False
    assert verify_chain(u, a, o, policy(subject="events.x", action="pub"))["ok"] is False
