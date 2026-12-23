# DHARMA TRACE — Threat Model

Version: Phase 1 (0.1.x). Method: asset-centred analysis with STRIDE-style categories, trust boundaries and residual-risk tracking. This is a working engineering threat model, not a certified assessment. It must be revised before Phase 2 and before any institutional pilot.

## 1. Scope

**In scope:** the Phase 1 control plane (FastAPI API, Next.js workspace, PostgreSQL, Redis rate limiting, encryption-key wrapping, audit chain) and the forward-looking risks that Phase 2+ must not inherit.

**Out of scope for this revision:** evidence ingestion, infrastructure enrichment, financial analysis, campaign graphs, AI models and exchange gateways, because those components do not exist yet. Section 6 records threats that must be designed for in those phases.

## 2. Assets

| Asset | Why it matters | Phase 1 location |
| --- | --- | --- |
| Passwords and password hashes | Account takeover | `users.password_hash` |
| MFA seeds and recovery codes | Second-factor bypass | `users.mfa_secret_encrypted`, `recovery_codes` |
| Access and refresh tokens, CSRF tokens | Session hijacking | Cookies / client headers / hashed refresh rows |
| Tenant DEKs, master wrapping key, MFA encryption key | Confidentiality of tenant data and MFA seeds | `tenant_keys.wrapped_dek`; environment variables |
| Audit trail and chain head | Accountability, non-repudiation, incident reconstruction | `audit_events`, `audit_heads` |
| Membership and role data | Privilege and access decisions | `memberships`, `invitations` |
| Tenant configuration and existence | Metadata confidentiality | `tenants` |
| Evidence originals, case data, indicators | Investigation integrity and privacy | Evidence metadata, custody chains, cases, case-evidence links and case events in PostgreSQL; encrypted evidence originals in the tenant object store (Phase 2) |
| Authorised financial records | High-sensitivity personal/financial data | Not stored yet (Phase 4+) |
| Model artifacts, datasets, evaluation results | Reproducibility, bias and overclaim risk | Not present yet (Phase 6+) |
| Standards schemas and exchange records | Interoperability and policy compliance | `standards/` (drafts) |

## 3. Actors and assumptions

**Actors**

- Unauthenticated internet client or automated scanner.
- Authenticated member with a low-privilege role (analyst, reviewer, auditor).
- Authenticated tenant administrator or owner acting maliciously or by mistake.
- Attacker holding a stolen password, session or refresh token.
- Rogue platform/database operator with infrastructure access.
- Supply-chain attacker in dependencies, CI or container images.
- Future analyst or institution attempting to exceed lawful purpose or cross-border rules.

**Assumptions**

- TLS is terminated correctly in production and secure cookies are enabled. Local HTTP is development-only.
- The host, container runtime and database are patched and access-controlled by the operator.
- The environment master key and JWT secret are strong, stored outside the repository and rotated on suspected compromise.
- Reverse proxies, if added, are configured to prevent header spoofing; the Phase 1 rate limiter uses the direct peer address and does not trust `X-Forwarded-For` for client identity.
- PostgreSQL RLS is an additional layer, not the only control. Local Compose runs a superuser, where RLS is bypassed; application scoping remains active.
- No sensitive real-world case data is loaded into Phase 1.

## 4. Trust boundaries

1. **Browser ↔ Next.js app** — public internet; static assets and client-side UI; no secret key material in the browser.
2. **Browser ↔ API** — CORS-controlled, cookie or bearer credentials; CSRF and Origin checks.
3. **Next.js server/runtime ↔ API** — public API surface; the web app receives no privileged database access.
4. **API ↔ PostgreSQL** — tenant-scoped transactions; RLS when the runtime role is unprivileged; audit triggers.
5. **API ↔ Redis** — rate-limit state only; outage fails closed.
6. **API ↔ environment secrets** — JWT secret, master key and MFA key injected at runtime; not in source control.
7. **Future: control plane ↔ tenant data plane** — separate evidence stores and keys; no cross-tenant queries.
8. **Future: institution ↔ institution (exchange)** — policy gateway, explicit sharing agreements, TAXII collections, signed checkpoints.

## 5. Phase 1 threats and mitigations

| ID | STRIDE | Threat | Mitigation implemented | Residual risk / next action |
| --- | --- | --- | --- | --- |
| T1 | Spoofing | Credential stuffing or password guessing | Argon2id; 12-char policy; IP + account rate limits; five-failure lockout; generic 401; dummy hash for unknown accounts | Distributed low-and-slow attacks are not fully stopped. Add breached-password corpus, anomaly alerts, CAPTCHA/proof-of-work or OIDC step-up; monitored in later phase |
| T2 | Spoofing | Session theft via XSS or CSRF | Access/refresh cookies `HttpOnly`, `SameSite=Lax`; 15-min access token; CSRF double submit + Origin allowlist; CSP on web app; no tokens in localStorage | Next.js CSP uses `unsafe-inline` and `unsafe-eval` for compatibility. Tighten with nonces in deployment. Any XSS on the web origin can act as the user |
| T3 | Spoofing | Stolen refresh token replayed | Rotation on every use; replay revokes the session; refresh cookie path restricted; CSRF required | If attacker uses a token before the legitimate client, the legitimate client's next refresh triggers reuse detection but the attacker may already hold a valid access token. Alerting on reuse is manual (audit query) |
| T4 | Elevation of privilege | Member changes role, owner or another tenant's access | Server-side RBAC; no owner assignment via invitation/update; self-change blocked; admins cannot modify owners; current membership role used for authorization; denied actions audited; tests cover denial paths | No ownership transfer or co-owner feature yet. Future transfer flow needs re-authentication and dual control |
| T5 | Elevation / Info disclosure | Cross-tenant IDOR or missing `tenant_id` predicate | Services pass tenant from principal; cross-tenant IDs return 404; scoped tokens bind tenant before RLS lookup; RLS policies on all tenant-owned tables; isolation tests; PostgreSQL 16 integration test proves RLS with a non-superuser `NOBYPASSRLS` role | Local Compose still uses a superuser for the API, where RLS is bypassed. Enforce a non-superuser runtime role in deployment and run the PostgreSQL CI job before pilot |
| T6 | Info disclosure | One tenant's DEK or data exposed to another tenant | Independent random DEK per tenant; AES-256-GCM wrap with tenant + version AAD; MFA key separated from master key; wrapped material never returned by API; cross-tenant AAD unwrap fails in tests | Environment master key compromise exposes all wrapped DEKs. No KMS/HSM, no KEK rotation, no split custody yet. Production requires external KMS and access separation |
| T7 | Spoofing | MFA bypass, OTP replay, recovery-code abuse | Short-lived MFA challenge JWT; TOTP step replay tracking; single-use hashed recovery codes; failure lockout; MFA challenge not issued before valid password; session AMR recorded | Real-time phishing/relay of OTP is possible. No WebAuthn/passkeys yet. Recovery codes are stored as fast hashes protected by account authentication and rate limits |
| T8 | Spoofing | Invitation hijack or reuse | 256-bit random token; only SHA-256 hash stored; 72-hour expiry; single use; email binding; existing accounts must confirm password; no auto-session on acceptance | E-mail delivery is manual. If the inviter sends the link over a compromised channel, the invitee's email account or existing password is still required, but a new-account link could be claimed by whoever possesses it. Recommended: add verified email delivery and domain allowlists before pilot |
| T9 | Repudiation / Tampering | Audit log altered or deleted, or action denied without record | Per-tenant SHA-256 chain; locked head row; append-only triggers on PostgreSQL; verification endpoint; denied authorizations audited; tests detect payload tamper | Database superuser can rewrite the whole chain and recompute hashes, or disable triggers. No WORM export or external signed checkpoint. Schedule signed checkpoints before pilot |
| T10 | Info disclosure | Account, tenant or membership enumeration | Generic login errors; dummy Argon2 verify; 404 for other-tenant resource IDs; member directory scoped | Registration reveals whether an email or workspace slug exists (`409`). Rate limiting reduces scraping but this is an accepted trade-off; revisit with privacy-preserving onboarding |
| T11 | Denial of service | Exhaust API with large bodies, expensive hashing or MFA attempts | 1 MiB JSON body limit; registration/login/MFA/invite/refresh/verify rate limits; Redis fail-closed; Argon2 cost is bounded | No WAF, load shedding, per-tenant quotas or queue backpressure. Login rate limiting can lock out shared NAT users. Add edge limits and alerting in deployment |
| T12 | Info disclosure | Secrets in logs, repo, error responses or backups | `.env` ignored; secret generator; no secret logging; generic 500 envelope; Pydantic errors omit values; production settings fail closed | Secrets live in process environment; a host operator can read them. No secret manager, no log redaction pipeline yet. Use managed secrets and central logging controls |
| T13 | Tampering | Vulnerable or malicious dependency / CI compromise | Lockfile committed; dependency audit jobs defined; container builds use non-root users | Audit jobs not executed here; no SBOM, image signing, provenance attestation or pinned Docker image digests. Add in Phase 9 |
| T14 | Elevation / Info disclosure | Rogue database or platform operator | Least-privilege app code; hashed tokens; wrapped keys; audit triggers; RLS when unprivileged | Current DB role is superuser locally; no separation of migrator/runtime roles, no HSM, no break-glass process. Required before pilot |
| T15 | Tampering | Rate-limit bypass behind proxy | Direct peer IP used; Redis shared limiter | If deployed behind a proxy, all requests share the proxy IP unless the app is configured for trusted proxy headers. Document and implement trusted-proxy handling with the deployment |
| T16 | Spoofing | JWT forgery or algorithm confusion | HS256 allowlist, issuer/audience/type checks, >=32-char secret, short expiry, session check against DB, production config validation | Single symmetric secret shared by issuer and verifier. External OIDC with asymmetric JWKS is planned before federation; rotate JWT secret invalidates all access tokens but not refresh sessions |
| T17 | Tampering | CSRF on state-changing endpoints | Double-submit cookie + custom header; Origin allowlist; SameSite=Lax; refresh and logout also protected | Exempt public auth endpoints (login, register, MFA verify, invitation acceptance) do not require CSRF but enforce Origin. Login CSRF could log a victim into an attacker's account if Origin is absent in a non-browser client; browser requests send Origin |
| T18 | Info disclosure | Error messages leak internal state | Generic error envelope; unexpected exceptions masked; request ID for correlation | Server logs may contain exception details and should be access-controlled. Do not enable debug mode in deployment |

## 6. Future-phase threats that must shape design

These are not implemented; they are recorded so later phases do not treat them as afterthoughts.

| Phase | Threat | Required control direction |
| --- | --- | --- |
| 2 Evidence | Original file altered, replaced or silently deleted | Content-addressed storage, immutable originals, per-tenant keys, SHA-256 re-verification, hash-chained custody events with head tracking, PostgreSQL append-only triggers, signed custody checkpoints |
| 2 Evidence | Malicious uploaded file attacks parser or analyst workstation | Type/size limits, sandboxed parsing workers, no macro execution, antivirus integration, safe rendering, parser isolation |
| 2 Evidence | Evidence leak across tenants | Separate institutional evidence storage, per-tenant KMS keys, no shared buckets, tenant-tagged object paths, access logs per tenant |
| 3 Intelligence | Unverified or poisoned public indicator causes false link | Source provenance, collection timestamps, confidence and verification states, independent corroboration, analyst review, expiry of indicators |
| 3 Intelligence | Active scanning or collection against third parties | Passive public-source collection only, egress allowlists, DNS/CT logs via approved sources, no unauthorised scanning |
| 4 Financial | Unauthorised bank access, interception, account tracking, identity disclosure | Only lawfully obtained authorised records imported by the institution; no bank credentials or APIs; minimisation/pseudonymisation; separate restricted environment and access records |
| 4 Financial | Algorithmic hypothesis presented as observed fact | Explicit `observed`/`inferred`/`hypothesis` labels, source references, human review, no automatic reporting |
| 5 Campaigns | Entity-resolution error links innocent people or organisations | Candidate-only outputs, alternative hypotheses, reviewer confirmation, no identity or guilt claim, sensitivity analysis |
| 6 AI | Model overconfidence, bias, data leakage, non-reproducibility | Versioned models and datasets, calibration, explainability, group fairness checks where appropriate, evaluation reports, provider-independent interface, no training on unauthorised data |
| 6 AI | Prompt injection via evidence text in NLP/multimodal pipelines | Treat extracted text as untrusted data, separate instructions from content, constrained tool access, output validation and provenance marks |
| 7 Exchange | Uncontrolled cross-border or cross-tenant sharing | Policy gateway, handling metadata enforcement, jurisdiction checks, explicit data-sharing agreements, TAXII collection authorisation, exchange audit and revocation |
| 8–10 Operations | Weak pilot security or overstated capability | Independent penetration test, performance validation, threat-model update, pilot scope limited to synthetic data first, published limitations |

## 7. Security test coverage and gaps

**Covered by automated tests (SQLite, in-process):** authentication failures, lockout, CSRF, Origin rejection, cookie flags, refresh rotation/reuse, session revocation, MFA replay and recovery, role denials, cross-tenant member/audit access, audit tamper detection, key wrapping/rotation, production config fail-closed, headers, rate limiting, standards schema rules, evidence integrity, custody hash chains, case RBAC, case-evidence links, timeline reconstruction and cross-tenant case isolation.

**Covered by PostgreSQL integration tests:** migrations, RLS tenant isolation on every tenant-scoped table with a non-superuser `NOBYPASSRLS` role, transaction-local context reset, cross-tenant write rejection, and append-only triggers for UPDATE, DELETE and TRUNCATE on `audit_events` and `evidence_custody_events`.

**Not covered here:** Redis limiter behaviour, container hardening, TLS, browser XSS, dependency vulnerabilities, load/DoS behaviour, backup restore, incident response rehearsal, external penetration test.

## 8. Open decisions

- OIDC provider choice and claim mapping per institution.
- KMS/HSM backend and key custody ceremony.
- Trusted-proxy configuration and edge rate limiting.
- External audit checkpoint storage and signing-key custody.
- Laws-and-jurisdiction matrix for processing real data.
- Data-sharing agreement template and TAXII collection policy model for Phase 7.
