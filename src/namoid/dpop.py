"""Request-bound API authentication; signature verification remains mandatory.

This module is independent of Hosted Auth and MCP and uses the SDK's existing
JOSE dependency. Native/TWA integration remains unreleased and unqualified.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import re
import secrets
import time
from collections.abc import Awaitable, Callable, Mapping
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from joserfc import jwk, jws, jwt
from joserfc.errors import JoseError

from namoid._errors import NamoIDError

__all__ = ["NamoIDDpopError", "authenticate_dpop_request", "verify_dpop_request"]

ConsumeProof = Callable[[str, int], Awaitable[bool]]
VerifyAccessToken = Callable[..., Awaitable[Mapping[str, Any]]]


class NamoIDDpopError(NamoIDError):
    """A token or request proof was rejected, without exposing credentials."""


def _failure(code: str) -> NamoIDDpopError:
    return NamoIDDpopError(code, code=code)


def _hash(value: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(value.encode()).digest()).rstrip(b"=").decode()


def _equal(left: object, right: object) -> bool:
    return (
        isinstance(left, str)
        and isinstance(right, str)
        and left.isascii()
        and right.isascii()
        and secrets.compare_digest(left, right)
    )


def _number(value: object) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def _canonical_uri(value: str) -> str:
    parsed = urlsplit(value)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username
        or parsed.password
    ):
        raise ValueError("invalid_request_url")
    authority = parsed.hostname.lower()
    if ":" in authority:
        authority = f"[{authority}]"
    if parsed.port not in (None, 443 if parsed.scheme == "https" else 80):
        authority += f":{parsed.port}"
    return urlunsplit((parsed.scheme, authority, parsed.path or "/", "", ""))


async def verify_dpop_request(
    *,
    authorization: str,
    proof: str | None = None,
    method: str,
    url: str,
    claims: Mapping[str, Any],
    consume_proof: ConsumeProof,
) -> None:
    """Check a proof against ALREADY signature/issuer/audience-verified claims.

    Prefer ``authenticate_dpop_request`` at an API boundary. ``consume_proof``
    must atomically reserve a shared key with NX+TTL across all API workers.
    A sender-constrained token is never accepted through Bearer authentication.
    """
    bound = claims.get("cnf")
    if "cnf" not in claims:
        if not isinstance(authorization, str) or not re.fullmatch(r"Bearer [^\s]+", authorization):
            raise _failure("invalid_token_type")
        return
    if not isinstance(bound, Mapping) or not isinstance(bound.get("jkt"), str) or not bound["jkt"]:
        raise _failure("invalid_token")
    if (
        not isinstance(authorization, str)
        or not re.fullmatch(r"DPoP [^\s]+", authorization)
        or not isinstance(proof, str)
        or len(proof) > 8192
        or not callable(consume_proof)
    ):
        raise _failure("invalid_dpop_proof")
    try:
        header = jws.extract_compact(proof.encode()).headers()
        public = header.get("jwk")
        if (
            header.get("typ") != "dpop+jwt"
            or header.get("alg") != "ES256"
            or not isinstance(public, dict)
            or public.get("kty") != "EC"
            or public.get("crv") != "P-256"
            or "d" in public
            or not isinstance(public.get("x"), str)
            or not isinstance(public.get("y"), str)
        ):
            raise ValueError("invalid_dpop_proof")
        thumbprint = _hash(
            json.dumps(
                {key: public[key] for key in ("crv", "kty", "x", "y")},
                sort_keys=True,
                separators=(",", ":"),
            )
        )
        if not _equal(bound["jkt"], thumbprint):
            raise ValueError("invalid_dpop_proof")
        payload = jwt.decode(proof, jwk.import_key(public, "EC"), algorithms=["ES256"]).claims
        issued = payload.get("iat")
        identifier = payload.get("jti")
        if (
            not _number(issued)
            or not -5 <= time.time() - issued <= 60
            or payload.get("htm") != method.upper()
            or payload.get("htu") != _canonical_uri(url)
            or not isinstance(identifier, str)
            or not 16 <= len(identifier) <= 200
            or not _equal(payload.get("ath"), _hash(authorization[5:]))
        ):
            raise ValueError("invalid_dpop_proof")
    except (JoseError, ValueError, TypeError, KeyError, AttributeError, UnicodeError) as exc:
        raise _failure("invalid_dpop_proof") from exc
    # Store outages propagate and fail authentication; they never become acceptance.
    if not await consume_proof(_hash(thumbprint + ":" + identifier), 120):
        raise _failure("dpop_replay")


async def authenticate_dpop_request(
    *,
    verify_access_token: VerifyAccessToken,
    issuer: str,
    audience: str,
    authorization: str,
    proof: str | None = None,
    method: str,
    url: str,
    consume_proof: ConsumeProof,
) -> Mapping[str, Any]:
    """Compose a mandatory access-JWT verifier with request-proof verification.

    The async verifier must validate the JWT's signature, trusted issuer and
    API audience. This helper additionally checks access-token claims and proof.
    Authorize required scopes from the returned claims. An ID token is not an
    API access token. No Hosted Auth or MCP framework is imported here.
    """
    if not callable(verify_access_token) or not issuer or not audience:
        raise _failure("jwt_verifier_configuration_required")
    match = (
        re.fullmatch(r"(Bearer|DPoP) ([^\s]+)", authorization)
        if isinstance(authorization, str)
        else None
    )
    if not match:
        raise _failure("invalid_token_type")
    claims = await verify_access_token(match.group(2), issuer=issuer, audience=audience)
    if not isinstance(claims, Mapping):
        raise _failure("invalid_token")
    audiences = claims.get("aud", [])
    if isinstance(audiences, str):
        audiences = [audiences]
    now = time.time()
    if (
        claims.get("iss") != issuer
        or not isinstance(audiences, (list, tuple))
        or audience not in audiences
        or claims.get("token_use") != "access"
        or not _number(claims.get("exp"))
        or not claims["exp"] > now
        or not _number(claims.get("nbf", 0))
        or claims.get("nbf", 0) > now + 5
    ):
        raise _failure("invalid_token")
    await verify_dpop_request(
        authorization=authorization,
        proof=proof,
        method=method,
        url=url,
        claims=claims,
        consume_proof=consume_proof,
    )
    return claims
