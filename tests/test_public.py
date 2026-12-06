"""Public acceptance tests for token introspection."""

from __future__ import annotations

import hashlib

import pytest

from introspect import (
    STAGES,
    apply_policy,
    check_claims,
    compile_policy,
    load_record,
    parse_request,
    profile,
    render_response,
    run_introspection,
)

TOKEN = "abcdefghijklmnop"
DIGEST = hashlib.sha256(TOKEN.encode("ascii")).hexdigest()[:32]


def policy(**over):
    raw = {
        "audiences": ["https://rs.example", "https://api.example"],
        "scopes": ["read:orders", "write:orders", "admin:orders"],
        "max_lifetime": 600,
        "skew": 3,
        "require_hint": False,
    }
    raw.update(over)
    return {"policy": raw}


def record(**over):
    raw = {
        "active": True,
        "iat": 900,
        "nbf": 950,
        "exp": 1200,
        "scope": ["write:orders", "read:orders"],
        "aud": ["https://rs.example"],
        "client_id": "client-a",
        "token_type": "Bearer",
    }
    raw.update(over)
    return raw


def boxes(**over):
    return {DIGEST: record(**over)}


def caller(**over):
    raw = {
        "client_id": "client-a",
        "scopes": ["read:orders", "write:orders"],
        "audiences": ["https://rs.example"],
    }
    raw.update(over)
    return raw


def parsed(**over):
    return compile_policy(policy(**over))


def shaped(**over):
    return parse_request(parsed(), {"token": TOKEN, **over})


def looked(**over):
    return load_record(shaped(), boxes(**over))


def claimed(now=1000, **over):
    return check_claims(looked(**over), now)


def policied(requester=None, **over):
    return apply_policy(claimed(**over), requester or caller())


def test_request_shape_checks_length_and_hint():
    assert shaped()["state"] == "shaped" and shaped()["digest"] == DIGEST
    assert parse_request(parsed(), {"token": TOKEN, "token_type_hint": "access_token"})["hint"] == "access_token"
    with pytest.raises(ValueError):
        parse_request(parsed(), {"token": "abcdefghijklmno"})
    with pytest.raises(ValueError):
        parse_request(parsed(), {"token": TOKEN, "token_type_hint": "id_token"})


def test_window_edges_are_inclusive_within_skew():
    assert check_claims(looked(), 1200)["state"] == "claimed"
    assert check_claims(looked(), 1201)["reason"] == "window"
    assert check_claims(looked(), 947)["state"] == "claimed"
    assert check_claims(looked(), 946)["reason"] == "window"


def test_lifetime_boundary_is_inclusive():
    assert check_claims(looked(exp=1500), 1000)["state"] == "claimed"
    assert check_claims(looked(exp=1501), 1000)["reason"] == "lifetime"


def test_policy_audience_must_cover_every_entry():
    body = record(aud=["https://rs.example", "https://evil.example"])
    state = apply_policy(
        check_claims(load_record(shaped(), boxes(**body)), 1000),
        caller(audiences=["https://rs.example", "https://evil.example"]),
    )
    assert state["state"] == "inactive" and state["reason"] == "audience"


def test_scope_is_narrowed_to_the_caller():
    state = policied(caller(scopes=["read:orders", "admin:orders"]))
    assert state["state"] == "policied" and state["scope"] == ["read:orders"]
    assert state["token_type"] == "Bearer" and state["exp"] == 1200