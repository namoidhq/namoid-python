# Native request proof helper

Unpublished standalone Python package. Validate the access token with your existing
JWT verifier (signature, issuer, audience, expiry, scope). Use
`authenticate_dpop_request` with a required `verify_access_token(token, issuer=...,
audience=...)` callback to the existing SDK verifier; it checks claims and proof before
returning the authenticated claims. Authorize scopes from those claims. The low-level
proof primitive is
`await namoid_native.verify_dpop_request(...)` for already verified claims, with the actual method, URL, Authorization
header, DPoP header and validated claims. Supply `consume_proof(key, ttl)` backed by a
shared atomic NX+TTL store. Never use a per-process replay cache in a multiworker API.
The helper rejects a sender-constrained token presented as Bearer. Offline JWT/proof
validation cannot observe immediate revocation; short access-token lifetime or online
session validation bounds that limitation.
