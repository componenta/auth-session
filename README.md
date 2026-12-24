# Componenta Auth Session

Authentication-session contracts and lifecycle for Componenta Auth 5.

This branch requires `componenta/auth ^5.0`, `componenta/identity ^1.3` and `componenta/random-token ^1.1`. Session and pre-authentication credentials keep their distinct types, wire formats and redacted representations.

This package owns the logical authenticated session model. It does not depend
on `componenta/session`, HTTP, cookies, Cycle ORM or a database implementation.

Related packages:

- `componenta/auth-session-database` — persistent storage.
- `componenta/auth-session-http` — browser/HTTP transport, middleware and session-bound CSRF.
- `componenta/auth-session-app` — Componenta DI parameter integration.

## Session timestamps

`AuthSession::$authenticatedAt` is the initial successful login time and remains
unchanged during credential rotation or reauthentication. `reauthenticatedAt`
and `reauthenticationEvidence` describe the latest fresh proof; `evidence`
describes the cumulative authentication evidence.

Assurance requirements use `AuthenticationEvidence::isValidIdentifier()` for both methods and capabilities.
They always check the current `evidence` first. When `maxAge`
is set, the initial login or latest reauthentication proof must also establish
freshness for those methods and capabilities. A privilege-change rotation can
replace current evidence while preserving the historical reauthentication
proof; that historical proof cannot restore a method or capability removed
from current evidence.

The session model has no `createdAt` property or constructor argument. When
migrating from a pre-1.0 development snapshot, remove `createdAt:` from named
calls and the timestamp immediately before `authenticatedAt` from positional
calls. Pre-authentication transactions still have their own `createdAt`, because
they exist before authentication.

## Session metadata

Metadata stores bounded scalar or null values under validated names. Numeric
names such as `'0'` and `'42'` follow PHP's integer array-key normalization;
their identity is preserved during persistence. Names with leading zeros such
as `'001'` remain distinct string keys.

### Grant compensation

`AuthSessionManagerInterface::revokeGrant(AuthSessionGrant $grant, RevocationReason $reason): void`
is for compensation when a newly issued bearer cannot be published. Storage
implementations must match the UUID, subject, generation and credential in one
atomic conditional revocation. A stale, missing or already revoked grant is a
no-op. Do not implement this by checking currency and then calling the
unconditional `revoke()`: a concurrent rotation can occur between them.

`revoke()` and `revokePresentedCredential()` retain their session-wide
revocation semantics for explicit logout or security actions.
Custom session managers must implement the new method for Session 2.

Assurance checks reject expired sessions and future authentication or
reauthentication timestamps, including requirements without a maximum age.
Freshness limits accept any non-negative integer number of elapsed seconds.
The exact boundary is inclusive, including microseconds and across daylight-saving transitions. These checks apply to
the provided snapshot; storage revocation must still be checked where the
application requires an authoritative current session.
