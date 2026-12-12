# Native proof helper migration validation

Validated 2026-12-12 on Python 3.13. Native/TWA integration remains unreleased;
the Python 3.10 floor is retained and included in CI, not locally executed here.

| Check | Result |
|---|---|
| Full SDK suite | 118 passed: Hosted Auth, MCP/FastMCP, proof checks and modularity |
| Wheel-backed SDK suite | Same 118 passed from a temporary installed development wheel |
| Distribution | `namoid-0.3.0.dev0` wheel and sdist build; no standalone distribution |
| Dependencies | Existing joserfc reused; no PyJWT addition |
| Import boundaries | Root remains lazy; dpop loads neither Hosted Auth, HTTP client nor MCP framework |
| Errors | Validation uses NamoIDDpopError, a shared NamoIDError subclass |
| CI | Existing full/core matrix includes proof tests; actionlint passes |
| Lint | New proof module/tests pass Ruff lint and formatting |

The two SDK helper tests formerly in `idp/unit_tests/test_android_security.py`
were moved and expanded with real signed proof tests: replay, wrong key/signature,
method/URI/hash, invalid times, missing verifier, wrong issuer/API audience,
malformed public keys/confirmation, invalid access claims and replay-store outage.
No proof authority is consumed for rejected requests.

Three signed-token tests reproduced cnf acceptance in the existing Bearer-only
MCP token verifier. The new guard rejects those tokens because that entry point
cannot verify request proofs. The request-aware dpop helper remains separate and
requires a signature/issuer/audience-checking API JWT callback.

Imported helper history: `00c9e7b034f2acc1e964474c52363bb96498bf0c` from
`PolyMindsLabs/idp/sdks/python`. Backend protocol tests remain in idp; no duplicated
helper implementation or cross-repository runtime dependency remains there.
No PyPI publication or production enablement was performed.
