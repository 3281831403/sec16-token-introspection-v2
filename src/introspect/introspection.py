"""Policy driven OAuth 2.0 token introspection.

Stages run in one fixed order: policy parse, request shape, record lookup,
claim window, policy projection, response render.  Every refusal carries the
stage that produced it, so a caller can tell a malformed request from a token
that is merely no longer active.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid introspection"
STAGES = ("parse", "shape", "lookup", "claims", "policy", "render")
HINTS = ("access_token", "refresh_token")
HINT_TYPE = {"access_token": "Bearer", "refresh_token": "refresh_token"}
TOKEN = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
ORIGIN = re.compile(r"^https://[a-z0-9][a-z0-9.-]*[a-z0-9]$")
CLIENT = re.compile(r"^[a-z][a-z0-9._-]{2,31}$")
SCOPE = re.compile(r"^[a-z][a-z0-9:._-]{2,31}$")
DIGEST = re.compile(r"^[0-9a-f]{32}$")
MIN_LIFETIME = 60
MAX_LIFETIME = 3600
MAX_SKEW = 10
MAX_AUD = 3
MAX_SCOPES = 4
MAX_RECORDS = 64
RECORD_KEYS = ("active", "iat", "nbf", "exp", "scope", "aud", "client_id", "token_type")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _object(value, required, optional=()):
    if not isinstance(value, dict):
        _fail()
    if not set(required) <= set(value) <= set(required) | set(optional):
        _fail()
    return value


def _inactive(stage, reason):
    return {
        "state": "inactive",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "active": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "active": False,
        "reason": reason,
    }


def profile():
    """Report the vocabulary and the numeric envelopes of the profile."""
    return {
        "stages": list(STAGES),
        "hints": list(HINTS),
        "lifetime": [MIN_LIFETIME, MAX_LIFETIME],
        "skew": [0, MAX_SKEW],
        "scopes": [1, MAX_SCOPES],
        "audiences": [1, MAX_AUD],
    }


def compile_policy(document):
    """Validate the relying party policy once and freeze its vocabulary."""
    if not isinstance(document, dict) or set(document) != {"policy"}:
        _fail()
    raw = _exact(
        document["policy"],
        ("audiences", "scopes", "max_lifetime", "skew", "require_hint"),
    )
    audiences = []
    for item in _items(raw["audiences"], 1, MAX_AUD):
        text = _text(item, 64)
        if ORIGIN.match(text) is None or text in audiences:
            _fail()
        audiences.append(text)
    scopes = []
    for item in _items(raw["scopes"], 1, MAX_SCOPES):
        text = _text(item, 32)
        if SCOPE.match(text) is None or text in scopes:
            _fail()
        scopes.append(text)
    lifetime = _int(raw["max_lifetime"], MIN_LIFETIME, MAX_LIFETIME)
    skew = _int(raw["skew"], 0, MAX_SKEW)
    if not isinstance(raw["require_hint"], bool):
        _fail()
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "audiences": audiences,
        "scopes": scopes,
        "max_lifetime": lifetime,
        "skew": skew,
        "require_hint": raw["require_hint"],
    }


def parse_request(parsed, request):
    """Validate the introspection request and derive the storage digest."""
    if parsed.get("state") != "parsed":
        return parsed
    body = _object(request, ("token",), ("token_type_hint",))
    token = _text(body["token"], 128)
    if TOKEN.match(token) is None:
        _fail()
    hint = body.get("token_type_hint")
    if hint is not None and (not isinstance(hint, str) or hint not in HINTS):
        _fail()
    if hint is None and parsed["require_hint"]:
        return _inactive("shape", "hint")
    digest = hashlib.sha256(token.encode("ascii")).hexdigest()[:32]
    state = dict(parsed)
    state.update(
        {
            "state": "shaped",
            "stage": "shape",
            "stages": list(STAGES[:2]),
            "token": token,
            "digest": digest,
            "hint": hint,
        }
    )
    return state


def load_record(shaped, store):
    """Look the token digest up in the store and honour the revocation flag."""
    if shaped.get("state") != "shaped":
        return shaped
    if not isinstance(store, dict) or len(store) > MAX_RECORDS:
        _fail()
    for key, record in store.items():
        if DIGEST.match(key) is None:
            _fail()
        _exact(record, RECORD_KEYS)
        if not isinstance(record["active"], bool):
            _fail()
        _int(record["iat"], 0, 10 ** 9)
        _int(record["nbf"], 0, 10 ** 9)
        _int(record["exp"], 0, 10 ** 9)
        _text(record["client_id"], 32)
        for item in _items(record["scope"], 1, MAX_SCOPES):
            if SCOPE.match(_text(item, 32)) is None:
                _fail()
        for item in _items(record["aud"], 1, MAX_AUD):
            if ORIGIN.match(_text(item, 64)) is None:
                _fail()
    if shaped["digest"] not in store:
        return _inactive("lookup", "unknown")
    record = store[shaped["digest"]]
    if not record["active"]:
        return _inactive("lookup", "revoked")
    if record["token_type"] not in ("Bearer", "refresh_token"):
        _fail()
    state = dict(shaped)
    state.update(
        {
            "state": "looked",
            "stage": "lookup",
            "stages": list(STAGES[:3]),
            "record": record,
        }
    )
    return state


def check_claims(looked, now):
    """Check ordering, lifetime and the inclusive activation window."""
    if looked.get("state") != "looked":
        return looked
    record = looked["record"]
    policy = looked
    stamp = _int(now, 0, 10 ** 9)
    iat = record["iat"]
    nbf = record["nbf"]
    exp = record["exp"]
    if iat > nbf or nbf >= exp:
        return _inactive("claims", "ordering")
    if exp - iat > policy["max_lifetime"]:
        return _inactive("claims", "lifetime")
    if stamp > exp or stamp < nbf - policy["skew"]:
        return _inactive("claims", "window")
    state = dict(looked)
    state.update(
        {
            "state": "claimed",
            "stage": "claims",
            "stages": list(STAGES[:4]),
            "now": stamp,
            "iat": iat,
            "nbf": nbf,
            "exp": exp,
        }
    )
    return state


def apply_policy(claimed, requester):
    """Intersect record, policy and caller scopes while keeping record order."""
    if claimed.get("state") != "claimed":
        return claimed
    caller = _exact(requester, ("client_id", "scopes", "audiences"))
    client = _text(caller["client_id"], 32)
    if CLIENT.match(client) is None:
        _fail()
    asked = []
    for item in _items(caller["scopes"], 1, MAX_SCOPES):
        text = _text(item, 32)
        if SCOPE.match(text) is None or text in asked:
            _fail()
        asked.append(text)
    audiences = []
    for item in _items(caller["audiences"], 1, MAX_AUD):
        text = _text(item, 64)
        if ORIGIN.match(text) is None or text in audiences:
            _fail()
        audiences.append(text)
    record = claimed["record"]
    policy_audiences = set(claimed["audiences"])
    if any(text not in policy_audiences or text not in audiences for text in record["aud"]):
        return _inactive("policy", "audience")
    hint = claimed["hint"]
    if hint is not None and record["token_type"] != HINT_TYPE[hint]:
        return _inactive("policy", "hint")
    allowed = set(claimed["scopes"])
    granted = set(asked)
    chosen = []
    for text in record["scope"]:
        if text in allowed and text in granted and text not in chosen:
            chosen.append(text)
    if not chosen:
        return _inactive("policy", "scope")
    state = dict(claimed)
    state.update(
        {
            "state": "policied",
            "stage": "policy",
            "stages": list(STAGES[:5]),
            "scope": chosen,
            "client_id": client,
            "aud": list(record["aud"]),
            "token_type": record["token_type"],
            "record": record,
        }
    )
    state["chosen"] = chosen
    return state


def render_response(policied):
    """Render the active response with an exact key set."""
    if policied.get("state") != "policied":
        return policied
    return {
        "state": "rendered",
        "stage": "render",
        "stages": list(STAGES),
        "active": True,
        "scope": list(policied["scope"]),
        "client_id": policied["client_id"],
        "token_type": policied["token_type"],
        "exp": policied["exp"],
    }


def run_introspection(document, request, store, requester, now):
    """Drive parse, shape, lookup, claims, policy and render in order."""
    try:
        parsed = compile_policy(document)
        parsed["now"] = _int(now, 0, 10 ** 9)
    except (ValueError, TypeError):
        return _rejected("parse", "malformed_policy")
    try:
        shaped = parse_request(parsed, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("shape", "malformed_request")
    if shaped["state"] != "shaped":
        return shaped
    try:
        looked = load_record(shaped, store)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("lookup", "malformed_store")
    if looked["state"] != "looked":
        return looked
    try:
        claimed = check_claims(looked, parsed["now"])
    except (ValueError, TypeError, KeyError):
        return _rejected("claims", "malformed_claims")
    if claimed["state"] != "claimed":
        return claimed
    try:
        policied = apply_policy(claimed, requester)
    except (ValueError, TypeError, KeyError):
        return _rejected("policy", "malformed_requester")
    if policied["state"] != "policied":
        return policied
    try:
        return render_response(policied)
    except (ValueError, TypeError, KeyError):
        return _rejected("render", "malformed_render")