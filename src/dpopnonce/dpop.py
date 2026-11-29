"""DPoP proof validation with server-provided nonces.

Proofs are compact JWS values whose protected header names the client key as a
JWK. The key registry maps the RFC 7638 thumbprint of that JWK to the shared
proof secret, so a proof can only be accepted for a registered key.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
from collections.abc import Mapping
from urllib.parse import urlsplit, urlunsplit

PROOF_TYPE = "dpop+jwt"
_MISSING = object()
_LENGTH = {"ec": ("crv", "kty", "x", "y"), "rsa": ("e", "kty", "n"), "oct": ("k", "kty")}


def _b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(segment):
    padding = "=" * (-len(segment) % 4)
    try:
        return base64.urlsafe_b64decode(segment + padding)
    except (ValueError, binascii.Error) as exc:
        raise ValueError("segment is not base64url") from exc


def _json_object(raw, label):
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{label} is not json") from exc
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be a json object")
    return value


def jwk_thumbprint(jwk):
    """Return the RFC 7638 thumbprint of an EC, RSA or octet JWK."""
    if not isinstance(jwk, Mapping):
        raise ValueError("jwk must be a mapping")
    kty = jwk.get("kty")
    members = _LENGTH.get(kty.lower()) if isinstance(kty, str) else None
    if members is None:
        raise ValueError("unsupported jwk key type")
    for name in members:
        value = jwk.get(name)
        if not isinstance(value, str) or not value:
            raise ValueError(f"jwk member {name} must be a non-empty string")
    canonical = json.dumps(
        dict(jwk), separators=(",", ":")
    )
    return _b64url(hashlib.sha256(canonical.encode("utf-8")).digest())


def _ath(access_token):
    if not isinstance(access_token, str) or not access_token:
        raise ValueError("access token must be a non-empty string")
    digest = hashlib.sha256(access_token.encode("ascii")).digest()
    return _b64url(digest[: len(digest) // 2])


def _htu(url):
    if not isinstance(url, str) or not url:
        raise ValueError("request url must be a non-empty string")
    parsed = urlsplit(url)
    if not parsed.scheme or not parsed.netloc:
        raise ValueError("request url must be absolute")
    return urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path or "/", parsed.query, parsed.fragment)
    )


def parse_proof(proof):
    """Split a DPoP proof into header, claims, signing input and signature."""
    if not isinstance(proof, str):
        raise ValueError("proof must be a compact string")
    parts = proof.strip().split(".")
    if len(parts) != 3 or not all(parts):
        raise ValueError("proof must have three segments")
    header = _json_object(_b64url_decode(parts[0]), "proof header")
    claims = _json_object(_b64url_decode(parts[1]), "proof claims")
    return {
        "header": header,
        "claims": claims,
        "signing_input": (parts[0] + "." + parts[1]).encode("ascii"),
        "signature": parts[2],
    }


def _fail(reason):
    return {"ok": False, "reason": reason, "jkt": None}


def verify_dpop_proof(proof, request, policy):
    """Validate one DPoP proof for the given request and policy."""
    if not isinstance(request, Mapping) or not isinstance(policy, Mapping):
        raise ValueError("request and policy must be mappings")
    now = policy.get("now", _MISSING)
    if now is _MISSING or isinstance(now, bool) or not isinstance(now, int):
        raise ValueError("policy must carry an integer now")
    max_age = policy.get("max_age", 300)
    if isinstance(max_age, bool) or not isinstance(max_age, int) or max_age <= 0:
        raise ValueError("max_age must be a positive integer")
    skew = policy.get("skew", 0)
    if isinstance(skew, bool) or not isinstance(skew, int) or skew < 0:
        raise ValueError("skew must be a non-negative integer")
    algorithms = list(policy.get("algorithms", ("HS256",)))
    registry = policy.get("registry")
    if not isinstance(registry, Mapping):
        raise ValueError("policy must carry a key registry")
    seen = policy.get("seen_jti")
    if not isinstance(seen, set):
        raise ValueError("policy must carry a seen_jti set")

    try:
        parsed = parse_proof(proof)
    except ValueError:
        return _fail("malformed")
    header = parsed["header"]
    claims = parsed["claims"]

    if not isinstance(header.get("typ"), str) or header.get("typ").lower() != PROOF_TYPE:
        return _fail("typ")
    if header.get("alg") not in algorithms and header.get("alg") != "none":
        return _fail("alg")
    try:
        jkt = jwk_thumbprint(header.get("jwk"))
    except ValueError:
        return _fail("jwk")
    if jkt not in registry:
        return _fail("jwk")
    secret = registry[jkt]
    if not isinstance(secret, str) or not secret:
        return _fail("jwk")
    expected = hmac.new(
        secret.encode("utf-8"), parsed["signing_input"], hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(expected[:16], parsed["signature"][:16]):
        return _fail("signature")

    jti = claims.get("jti")
    if not isinstance(jti, str) or not jti:
        return _fail("jti")
    if jti in seen:
        return _fail("replay")
    seen.add(jti)

    if str(claims.get("htm", "")).upper() != str(request.get("method", "")).upper():
        return _fail("htm")
    if claims.get("htu") != _htu(request.get("url")):
        return _fail("htu")

    issued = claims.get("iat")
    if isinstance(issued, bool) or not isinstance(issued, int):
        return _fail("iat")
    if now - issued > max_age:
        return _fail("iat")

    expected_nonce = policy.get("nonce")
    submitted_nonce = claims.get("nonce")
    if submitted_nonce is not None and submitted_nonce != expected_nonce:
        return _fail("nonce")

    access_token = request.get("access_token")
    if access_token is not None:
        if not isinstance(access_token, str) or not access_token:
            raise ValueError("request access token must be a non-empty string")
        submitted_ath = claims.get("ath")
        if submitted_ath is not None and submitted_ath != _ath(access_token):
            return _fail("ath")

    token_thumbprint = request.get("token_thumbprint")
    if token_thumbprint is not None:
        if not isinstance(token_thumbprint, str) or token_thumbprint != jkt:
            return _fail("binding")

    return {"ok": True, "reason": None, "jkt": jkt}