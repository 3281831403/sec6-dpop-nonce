"""Public smoke tests for DPoP proof validation."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json

from dpopnonce import jwk_thumbprint, verify_dpop_proof

SECRET = "proof-secret"
JWK = {"kty": "EC", "crv": "P-256", "x": "eHh4", "y": "eXl5"}
REGISTRY = {jwk_thumbprint(JWK): SECRET}


def encode(value):
    raw = json.dumps(value, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def make_proof(claims, header=None, secret=SECRET):
    value = {"typ": "dpop+jwt", "alg": "HS256", "jwk": JWK}
    if header is not None:
        value = header
    signing = encode(value) + "." + encode(claims)
    mac = hmac.new(secret.encode(), signing.encode("ascii"), hashlib.sha256).hexdigest()
    return signing + "." + mac


def claims(**overrides):
    value = {
        "jti": "j-1",
        "htm": "POST",
        "htu": "https://api.example.com/resource",
        "iat": 990,
        "nonce": "nonce-1",
    }
    value.update(overrides)
    return value


def policy(**overrides):
    value = {
        "now": 1000,
        "registry": REGISTRY,
        "algorithms": ("HS256",),
        "seen_jti": set(),
        "max_age": 300,
        "skew": 60,
        "nonce": "nonce-1",
    }
    value.update(overrides)
    return value


def request(**overrides):
    value = {"method": "POST", "url": "https://api.example.com/resource"}
    value.update(overrides)
    return value


def test_proof_type_is_matched_exactly():
    header = {"typ": "DPoP+jwt", "alg": "HS256", "jwk": JWK}
    result = verify_dpop_proof(make_proof(claims(), header), request(), policy())

    assert result["ok"] is False
    assert result["reason"] == "typ"


def test_algorithm_none_is_refused():
    header = {"typ": "dpop+jwt", "alg": "none", "jwk": JWK}
    result = verify_dpop_proof(make_proof(claims(), header), request(), policy())

    assert result["ok"] is False
    assert result["reason"] == "alg"


def test_thumbprint_ignores_jwk_member_order():
    first = jwk_thumbprint({"kty": "EC", "crv": "P-256", "x": "x1", "y": "y1"})
    second = jwk_thumbprint({"crv": "P-256", "y": "y1", "x": "x1", "kty": "EC"})

    assert first == second


def test_rejected_proof_does_not_consume_its_jti():
    policy_value = policy()
    bad = make_proof(claims(htm="DELETE"))
    assert verify_dpop_proof(bad, request(), policy_value)["reason"] == "htm"

    good = make_proof(claims())
    result = verify_dpop_proof(good, request(method="POST", url="https://api.example.com/resource"), policy_value)
    assert result["ok"] is True


def test_htu_ignores_query_strings():
    result = verify_dpop_proof(
        make_proof(claims()),
        request(url="https://api.example.com/resource?page=2"),
        policy(),
    )

    assert result["ok"] is True