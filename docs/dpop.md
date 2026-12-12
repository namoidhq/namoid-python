# Native API request proofs — unreleased

The former standalone `namoid-native-server` helper is now `namoid.dpop` in the
existing `namoid` SDK. This addition is not in the existing PyPI release; use an
editable checkout or a locally built `0.3.0.dev0` wheel for integration assessment. No separate
distribution or additional JWT dependency is introduced. Python 3.10+ remains the
floor. Native Android/TWA production qualification remains pending.

```python
from namoid.dpop import authenticate_dpop_request, NamoIDDpopError

claims = await authenticate_dpop_request(
    verify_access_token=your_async_api_jwt_verifier,
    issuer=TRUSTED_ISSUER,
    audience=YOUR_REGISTERED_API_RESOURCE,
    authorization=request.headers.get("authorization", ""),
    proof=request.headers.get("dpop"),
    method=request.method,
    url=trusted_public_request_url,
    consume_proof=your_atomic_shared_replay_store,
)
# Authorize the required scopes from claims before handling the request.
```

The required async JWT verifier receives `token`, `issuer=...`, `audience=...` and
must verify the JWT signature and exact issuer/API audience. Do not substitute an
ID-token verifier or parse claims without checking a signature. The low-level
`verify_dpop_request` accepts already verified claims only. Sender-constrained
tokens require DPoP; Bearer presentation is rejected. Ordinary unbound access
tokens may use Bearer. Malformed confirmation claims fail closed.

`consume_proof(key, ttl_seconds)` must atomically reserve a replay key with NX+TTL
in shared storage, returning false for duplicates. Never use an in-process set in
a multiworker deployment. Store failures fail authentication. Use the actual HTTP
method and a gateway-validated public request URL; do not trust arbitrary forwarded
host headers. Resource-proof validation does not make access-token revocation
immediate: offline JWT validation observes revocation at expiry. Use short token
lifetimes or online session validation where immediate revocation is required.

Validation failures raise `NamoIDDpopError`, a `NamoIDError` subclass, with stable
`code` values and no credential contents. Map them to your API's authentication
response. Existing Hosted Auth and MCP imports do not import this module.

## Migration and provenance

Replace `namoid_native` imports with `namoid.dpop`. Errors now share the SDK's
`NamoIDError` hierarchy. The helper uses the existing `joserfc` dependency, keeping
one JOSE stack instead of the staged helper's separate PyJWT requirement.

Imported from `PolyMindsLabs/idp/sdks/python` at `ceefff29`, preserving helper-only
history `00c9e7b034f2acc1e964474c52363bb96498bf0c`. The two backend-hosted SDK helper
tests were moved into this SDK's suite with additional negative/security cases.
Do not maintain a second copy of this implementation in the backend repository.

The existing MCP token-only verifier remains Bearer-only and rejects tokens carrying
`cnf`. It is not a DPoP-capable signature-verifier callback. Use your API JWT verifier
with this module when accepting sender-constrained API requests.
