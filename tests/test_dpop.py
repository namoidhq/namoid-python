"""Migrated SDK proof tests plus negative authentication and malformed-input cases."""

import base64
import hashlib
import json
import time
from uuid import uuid4

import pytest
from joserfc import jwk, jwt

from namoid import NamoIDError
from namoid.dpop import NamoIDDpopError, authenticate_dpop_request, verify_dpop_request


def digest(value):
    return base64.urlsafe_b64encode(hashlib.sha256(value.encode()).digest()).rstrip(b"=").decode()


@pytest.fixture
def request_proof():
    key = jwk.ECKey.generate_key("P-256")
    public = key.as_dict(private=False)
    thumb = digest(
        json.dumps(
            {k: public[k] for k in ("crv", "kty", "x", "y")}, sort_keys=True, separators=(",", ":")
        )
    )
    claims = {
        "iss": "https://issuer.example",
        "aud": "https://api.example",
        "sub": "user",
        "exp": time.time() + 60,
        "token_use": "access",
        "cnf": {"jkt": thumb},
    }
    consumed = set()

    async def consume(identifier, ttl):
        assert ttl == 120
        if identifier in consumed:
            return False
        consumed.add(identifier)
        return True

    def signed(**overrides):
        payload = {
            "iat": int(time.time()),
            "jti": str(uuid4()),
            "htm": "GET",
            "htu": "https://api.example/items",
            "ath": digest("access"),
        }
        payload.update(overrides)
        return jwt.encode({"alg": "ES256", "typ": "dpop+jwt", "jwk": public}, payload, key)

    return (
        {
            "authorization": "DPoP access",
            "proof": signed(),
            "method": "GET",
            "url": "https://api.example/items?filter=1",
            "claims": claims,
            "consume_proof": consume,
        },
        signed,
        consumed,
    )


async def test_bound_proof_requires_correct_key_method_uri_hash_and_single_use(request_proof):
    request, _, consumed = request_proof
    await verify_dpop_request(**request)
    assert len(consumed) == 1
    with pytest.raises(NamoIDDpopError, match="dpop_replay"):
        await verify_dpop_request(**request)
    with pytest.raises(NamoIDDpopError, match="invalid_dpop_proof"):
        await verify_dpop_request(**{**request, "authorization": "Bearer access"})
    assert len(consumed) == 1


@pytest.mark.parametrize(
    "changes",
    [
        {"htm": "POST"},
        {"htu": "https://attacker.example/items"},
        {"ath": "wrong"},
        {"ath": "\u00e9"},
        {"iat": True},
        {"iat": "now"},
        {"iat": 0},
        {"iat": 99999999999},
        {"jti": "short"},
        {"jti": 10},
    ],
)
async def test_invalid_signed_proof_never_consumes_replay_authority(request_proof, changes):
    request, signed, consumed = request_proof
    with pytest.raises(NamoIDDpopError, match="invalid_dpop_proof"):
        await verify_dpop_request(**{**request, "proof": signed(**changes)})
    assert not consumed


@pytest.mark.parametrize(
    "public",
    [None, [], "invalid", 0, True, {}, {"kty": "EC", "crv": "P-256", "x": "x", "y": "y", "d": ""}],
)
async def test_malformed_public_keys_fail_with_shared_safe_error(request_proof, public):
    request, _, consumed = request_proof
    encode = lambda x: base64.urlsafe_b64encode(json.dumps(x).encode()).rstrip(b"=").decode()
    proof = f"{encode({'typ': 'dpop+jwt', 'alg': 'ES256', 'jwk': public})}.{encode({})}.aW52YWxpZA"
    with pytest.raises(NamoIDDpopError) as caught:
        await verify_dpop_request(**{**request, "proof": proof})
    assert isinstance(caught.value, NamoIDError)
    assert caught.value.code == "invalid_dpop_proof"
    assert not consumed


@pytest.mark.parametrize("bound", [None, {}, [], "invalid", {"jkt": 0}, {"jkt": ""}])
async def test_malformed_confirmation_does_not_downgrade_to_bearer(request_proof, bound):
    request, _, consumed = request_proof
    with pytest.raises(NamoIDDpopError, match="invalid_token"):
        await verify_dpop_request(
            **{**request, "authorization": "Bearer access", "claims": {"cnf": bound}}
        )
    assert not consumed


async def test_complete_authentication_calls_mandatory_jwt_verifier_first(request_proof):
    request, _, consumed = request_proof
    claims = request["claims"]
    calls = []

    async def verifier(token, **expected):
        calls.append((token, expected))
        return claims

    options = {k: v for k, v in request.items() if k != "claims"}
    options.update(verify_access_token=verifier, issuer=claims["iss"], audience=claims["aud"])
    assert await authenticate_dpop_request(**options) == claims
    assert calls == [("access", {"issuer": claims["iss"], "audience": claims["aud"]})]
    assert len(consumed) == 1
    with pytest.raises(NamoIDDpopError, match="jwt_verifier_configuration_required"):
        await authenticate_dpop_request(**{**options, "verify_access_token": None})
    with pytest.raises(NamoIDDpopError, match="invalid_dpop_proof"):
        await authenticate_dpop_request(**{**options, "proof": None})
    with pytest.raises(NamoIDDpopError, match="invalid_token"):
        await authenticate_dpop_request(**{**options, "audience": "other-api"})


@pytest.mark.parametrize(
    "claims_update",
    [
        {"aud": "other-api"},
        {"iss": "https://attacker.example"},
        {"token_use": "id"},
        {"exp": 0},
        {"exp": float("nan")},
        {"exp": float("inf")},
        {"exp": True},
        {"exp": 10**1000},
        {"nbf": float("nan")},
        {"nbf": True},
        {"nbf": "now"},
    ],
)
async def test_invalid_access_claims_are_rejected_before_proof_consumption(
    request_proof, claims_update
):
    request, _, consumed = request_proof

    async def verifier(token, **expected):
        return {**request["claims"], **claims_update}

    with pytest.raises(NamoIDDpopError, match="invalid_token"):
        await authenticate_dpop_request(
            verify_access_token=verifier,
            issuer=request["claims"]["iss"],
            audience=request["claims"]["aud"],
            **{k: v for k, v in request.items() if k != "claims"},
        )
    assert not consumed


async def test_invalid_signature_and_wrong_thumbprint_are_rejected(request_proof):
    request, _, consumed = request_proof
    header, payload, signature = request["proof"].split(".")
    other = jwk.ECKey.generate_key("P-256")
    forged = jwt.encode(
        {"alg": "ES256", "typ": "dpop+jwt", "jwk": other.as_dict(private=False)},
        {
            "iat": int(time.time()),
            "jti": str(uuid4()),
            "htm": "GET",
            "htu": "https://api.example/items",
            "ath": digest("access"),
        },
        other,
    )
    for bad in [forged, f"{header}.{payload}.{'A' * len(signature)}"]:
        with pytest.raises(NamoIDDpopError, match="invalid_dpop_proof"):
            await verify_dpop_request(**{**request, "proof": bad})
    assert not consumed


async def test_unbound_bearer_and_proof_store_outage(request_proof):
    request, _, consumed = request_proof
    await verify_dpop_request(
        **{**request, "claims": {}, "authorization": "Bearer access", "proof": None}
    )
    assert not consumed

    async def unavailable(*args):
        raise RuntimeError("replay_store_unavailable")

    with pytest.raises(RuntimeError, match="replay_store_unavailable"):
        await verify_dpop_request(**{**request, "consume_proof": unavailable})
