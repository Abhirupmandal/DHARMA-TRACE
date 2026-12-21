# DHARMA TRACE — Phase 10 Pilot Preparation

Status: Planning document. No institutional pilot has been approved or started. This document defines the gates that must be passed before any real institution loads real data into DHARMA TRACE.

## 1. Purpose

Phase 10 prepares DHARMA TRACE for a controlled pilot with one institution. The pilot is limited to synthetic data first. Real data may be used only after every gate in this document passes and the institution's legal and compliance functions approve.

## 2. Gate 1 — Lawful basis review

### 2.1 What must be documented

- The lawful basis for processing personal data under each applicable law (for example, Indian data protection law, GDPR where applicable, and sector-specific rules).
- The lawful basis for processing financial data, including the institution's own lawful authority to hold and analyse the records.
- The purpose limitation: investigation support, not automated accusation or reporting.
- The data controller / data processor relationship between the institution and the platform operator.
- A signed data processing agreement (DPA) defining roles, responsibilities, sub-processors, and breach notification timelines.

### 2.2 Required actions

- The institution's data protection officer (DPO) and legal counsel review all Phase 1–9 documentation.
- The platform operator confirms it acts as a processor under the DPA, with no independent rights to tenant data.
- The pilot scope is limited to one institution, one jurisdiction, and one defined use case.
- A lawful-basis register is created and maintained for each data category.
- Cross-border transfer rules are documented if any data leaves the institution's jurisdiction.

### 2.3 Evidence required

- Signed DPA.
- Lawful-basis register.
- DPO sign-off letter.
- Scope document limiting the pilot to one institution and one use case.

## 3. Gate 2 — Data Protection Impact Assessment (DPIA)

### 3.1 DPIA scope

The DPIA must cover:

- Description of the processing: what data is collected, stored, analysed and shared.
- Necessity and proportionality: is each data field needed for the stated purpose?
- Risk assessment: likelihood and severity of harm to individuals if data is misused or breached.
- Mitigation measures: encryption, access control, audit logging, retention, deletion.
- Residual risk after mitigation.
- Consultation with the DPO and affected stakeholders.

### 3.2 DPIA checklist

- [ ] Data categories identified (personal, financial, evidence, intelligence).
- [ ] Processing purposes documented and limited.
- [ ] Data minimisation applied (least fields needed).
- [ ] Retention periods defined per data class and jurisdiction.
- [ ] Access roles and review schedule documented.
- [ ] Encryption at rest and in transit confirmed.
- [ ] Key custody and rotation procedures documented.
- [ ] Breach notification procedure documented and tested.
- [ ] Data subject rights process defined (access, correction, erasure, portability).
- [ ] Cross-border transfer rules assessed.
- [ ] AI/ML impact assessed (bias, fairness, explainability, human review).
- [ ] Residual risk accepted by the DPO and institution leadership.

### 3.3 DPIA output

A written DPIA report signed by the DPO and the institution's security lead. The report must be updated whenever a new data category or processing purpose is added.

## 4. Gate 3 — Key custody

### 4.1 Current state (Phase 1)

- Master key and MFA key are stored as environment variables.
- Tenant DEKs are wrapped with AES-256-GCM under the master key.
- No KMS, HSM or key ceremony exists yet.

### 4.2 Pilot requirements

- Replace the environment master key with a KMS or HSM backend behind the `EnvelopeKeyManager` interface.
- Document a key custody ceremony: who holds key shares, how many are required, and how recovery works.
- Define a KEK rotation procedure: re-wrap all tenant DEKs under a new master key without data loss.
- Define a key destruction procedure for tenant offboarding.
- Test key rotation and recovery in a staging environment before pilot.
- Document what happens if a key is lost: total data loss for encrypted evidence, and the recovery path for authentication.

### 4.3 Key custody roles

| Role | Responsibility |
| --- | --- |
| Key custodian (institution) | Holds a key share; authorises key use |
| Key custodian (platform) | Holds a key share; manages infrastructure |
| Security lead | Oversees the ceremony and documents it |
| DPO | Approves key custody arrangements |

### 4.4 Evidence required

- KMS/HSM integration implemented and tested.
- Key custody ceremony documented and rehearsed.
- KEK rotation tested in staging.
- Key destruction procedure documented.

## 5. Gate 4 — External audit checkpoints

### 5.1 Current state (Phase 1)

- Per-tenant SHA-256 hash chain with verification endpoint.
- PostgreSQL append-only triggers on `audit_events`.
- No external checkpoint or WORM storage.

### 5.2 Pilot requirements

- Implement periodic signed audit checkpoints exported to independently controlled storage.
- Checkpoint frequency: at least daily, or after every N events (configurable).
- Checkpoint content: tenant ID, head sequence, last hash, timestamp, and a signature over these values.
- Signing key must be separate from the master key and held by a different custodian.
- Checkpoint storage must be in a different system from the primary database (different account, different region if possible).
- Verification procedure: recompute the chain from the last checkpoint and compare.
- Test checkpoint creation, verification, and tamper detection in staging.

### 5.3 Evidence required

- Checkpoint implementation and tests.
- Signed checkpoint samples in independent storage.
- Verification procedure documented and tested.
- Tamper detection demonstrated (modify an event, verify that the checkpoint catches it).

## 6. Gate 5 — Penetration test scope

### 6.1 Scope

The penetration test must cover:

- Authentication and session management (login, MFA, refresh, logout, session revocation).
- Authorization and tenant isolation (cross-tenant access, role escalation, IDOR).
- CSRF and Origin protection.
- Rate limiting and abuse controls.
- Cryptographic key handling (DEK wrapping, AAD binding, rotation).
- Audit log integrity (tamper detection, append-only enforcement).
- Input validation and injection (SQL, XSS, command injection).
- API endpoint security (error handling, information disclosure).
- Infrastructure security (TLS, headers, container hardening, secret management).
- Frontend security (CSP, XSS, CSRF token handling).

### 6.2 Out of scope for Phase 10

- Evidence ingestion and file parsing (Phase 2).
- Financial analysis and transaction graphs (Phase 4).
- AI model attacks (Phase 6).
- Exchange gateway (Phase 7).

### 6.3 Test methodology

- Black-box and grey-box testing.
- Automated scanning plus manual exploitation.
- Social engineering is out of scope (no phishing of staff).
- No denial-of-service testing against production.
- Testing against a staging environment with synthetic data only.

### 6.4 Deliverables

- Penetration test report with findings, severity ratings, and remediation recommendations.
- Remediation plan with timelines.
- Re-test after remediation.
- Sign-off from the security lead and DPO.

## 7. Gate 6 — Operational readiness

### 7.1 Monitoring and alerting

- Structured logging with request IDs.
- Alerts for: failed login spikes, refresh token reuse, audit chain verification failures, rate limit exhaustion, key rotation events.
- Dashboard for: active sessions, failed authentications, audit event volume, rate limit hits.

### 7.2 Backup and restore

- Automated PostgreSQL backups with point-in-time recovery.
- Tested restore procedure (documented in `DISASTER-RECOVERY.md`).
- Backup encryption and residency confirmed.
- Backup retention policy defined.

### 7.3 Incident response

- Incident response plan documented and rehearsed.
- Contact list for: institution DPO, security lead, platform operator, legal counsel.
- Breach notification timeline documented (regulatory requirements).
- Communication plan for affected users.

### 7.4 Documentation

- All documentation updated to reflect production configuration.
- Runbooks for: deployment, backup, restore, key rotation, incident response.
- User guide for institution administrators.

## 8. Pilot gate summary

All of the following must be true before any real data is loaded:

| Gate | Requirement | Owner | Status |
| --- | --- | --- | --- |
| 1 | Lawful basis review complete and signed | Institution DPO | Not started |
| 2 | DPIA completed and signed | Institution DPO | Not started |
| 3 | KMS/HSM key custody implemented and tested | Security lead | Not started |
| 4 | External audit checkpoints implemented and tested | Security lead | Not started |
| 5 | Penetration test completed and remediated | External tester | Not started |
| 6 | Operational readiness confirmed | Platform operator | Not started |

## 9. Pilot scope limitations

- One institution only.
- One jurisdiction only.
- Synthetic data first, then real data only after all gates pass.
- No cross-tenant or cross-institution sharing during pilot.
- No AI models or automated reporting during pilot.
- No financial data during initial pilot phase.
- Pilot duration: defined in the DPA, with a review checkpoint at 30, 60 and 90 days.

## 10. References

- `SECURITY.md` — implemented controls and known limitations.
- `docs/THREAT-MODEL.md` — threat model and residual risks.
- `docs/DATA-GOVERNANCE.md` — data governance baseline.
- `docs/DEPLOYMENT.md` — deployment guidance.
- `docs/DISASTER-RECOVERY.md` — backup and restore runbooks.
- `docs/ROADMAP.md` — phase dependencies.
- `docs/PHASE-1-PLAN.md` — Phase 1 scope and verification.
- `CONTRIBUTING.md` — development workflow and security review checklist.