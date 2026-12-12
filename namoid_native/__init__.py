"""Request proof verification after the application's existing JWT verifier."""

import base64
import hashlib
import json
import secrets
import time
from urllib.parse import urlsplit, urlunsplit

import jwt
from jwt.algorithms import ECAlgorithm


def _hash(value):
    return base64.urlsafe_b64encode(hashlib.sha256(value.encode()).digest()).rstrip(b"=").decode()


async def verify_dpop_request(*, authorization, proof, method, url, claims, consume_proof):
    key_id = claims.get("cnf", {}).get("jkt")
    if not key_id:
        if not authorization.startswith("Bearer "):
            raise ValueError("invalid_token_type")
        return
    if not authorization.startswith("DPoP ") or not proof or len(proof) > 8192:
        raise ValueError("invalid_dpop_proof")
    header = jwt.get_unverified_header(proof)
    jwk = header.get("jwk", {})
    if (
        header.get("typ") != "dpop+jwt"
        or header.get("alg") != "ES256"
        or jwk.get("kty") != "EC"
        or jwk.get("crv") != "P-256"
        or "d" in jwk
    ):
        raise ValueError("invalid_dpop_proof")
    thumbprint = _hash(
        json.dumps(
            {key: jwk[key] for key in ("crv", "kty", "x", "y")},
            sort_keys=True,
            separators=(",", ":"),
        )
    )
    if not secrets.compare_digest(key_id, thumbprint):
        raise ValueError("invalid_dpop_proof")
    payload = jwt.decode(
        proof,
        ECAlgorithm.from_jwk(json.dumps(jwk)),
        algorithms=["ES256"],
        options={
            "verify_aud": False,
            "verify_iat": False,
            "require": ["jti", "iat", "htm", "htu", "ath"],
        },
    )
    parsed = urlsplit(url)
    authority = parsed.hostname.lower()
    if ":" in authority:
        authority = f"[{authority}]"
    if parsed.port not in (None, 443 if parsed.scheme == "https" else 80):
        authority += f":{parsed.port}"
    expected_uri = urlunsplit((parsed.scheme, authority, parsed.path or "/", "", ""))
    issued = payload["iat"]
    if (
        isinstance(issued, bool)
        or not isinstance(issued, (float, int))
        or not -5 <= time.time() - issued <= 60
        or payload["htm"] != method.upper()
        or payload["htu"] != expected_uri
        or not isinstance(payload["jti"], str)
        or not 16 <= len(payload["jti"]) <= 200
        or not secrets.compare_digest(payload["ath"], _hash(authorization[5:]))
    ):
        raise ValueError("invalid_dpop_proof")
    if not await consume_proof(_hash(thumbprint + ":" + payload["jti"]), 120):
        raise ValueError("dpop_replay")


async def authenticate_dpop_request(
    *, verify_access_token, issuer, audience, authorization, proof, method, url, consume_proof
):
    """The required verifier validates JWT signatures with the existing server SDK."""
    if not callable(verify_access_token) or not issuer or not audience:
        raise ValueError("jwt_verifier_configuration_required")
    scheme, separator, token = authorization.partition(" ")
    if (
        scheme not in {"Bearer", "DPoP"}
        or not separator
        or not token
        or any(char.isspace() for char in token)
    ):
        raise ValueError("invalid_token_type")
    claims = await verify_access_token(token, issuer=issuer, audience=audience)
    audiences = claims.get("aud", [])
    if isinstance(audiences, str):
        audiences = [audiences]
    now = time.time()
    if (
        claims.get("iss") != issuer
        or audience not in audiences
        or claims.get("token_use") != "access"
        or isinstance(claims.get("exp"), bool)
        or not isinstance(claims.get("exp"), (int, float))
        or not claims["exp"] > now
        or claims.get("nbf", 0) > now + 5
    ):
        raise ValueError("invalid_token")
    await verify_dpop_request(
        authorization=authorization,
        proof=proof,
        method=method,
        url=url,
        claims=claims,
        consume_proof=consume_proof,
    )
    return claims
