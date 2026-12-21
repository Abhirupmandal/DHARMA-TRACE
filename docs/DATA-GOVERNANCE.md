# DHARMA TRACE — Data Governance

Status: policy baseline for Phase 1. It describes rules the platform must satisfy and honestly marks what is not yet enforced by code. It is not legal advice. Each institution must confirm its own lawful basis, retention duties and cross-border rules with its legal and compliance functions before loading real data.

## 1. Principles

1. **Lawful and limited purpose.** Process data only for legitimate investigation support, research or audited purposes under an identified lawful basis.
2. **Institution owns its data.** Each workspace belongs to one institution. DHARMA TRACE does not acquire rights to tenant data by hosting it.
3. **No implicit sharing.** Personal, financial and case records are never shared across tenants or institutions implicitly. Sharing requires an explicit, recorded policy decision.
4. **Provenance by default.** Every evidence item and finding must be traceable to its source, handling rules and processing history.
5. **Observed is not inferred.** Facts, algorithmic hypotheses and analyst assessments are labelled separately and never merged silently.
6. **Human judgement stays accountable.** AI or graph output never proves identity, guilt or criminal conduct, and never triggers automatic accusations or reports.
7. **Minimise and protect.** Collect the least data needed; separate highly sensitive categories; keep keys and access scoped; prefer pseudonymisation where the investigative purpose allows.
8. **Do not build capabilities that require unlawful access.** No bank intrusion or credentials, no communications interception, no physical tracking, no covert endpoint access.

## 2. Roles and accountability

| Role | Responsibility |
| --- | --- |
| Institution owner | Controls workspace membership, keys and settings; accountable for lawful use by the institution |
| Institution admin | Manages people and invitations; receives audit visibility |
| Analyst | Investigates authorised cases; creates and reviews findings within role limits (future phases) |
| Reviewer | Independent human review of inferred links and AI-assisted findings (future phases) |
| Auditor | Reads and verifies audit logs; reviews access and handling compliance |
| Data protection / legal officer (institution) | Approves lawful basis, retention, jurisdiction, data subject requests and sharing agreements; not a platform role |
| Platform operator | Runs infrastructure under contract and security controls; must not browse tenant content. No application impersonation backdoor exists |
| Model owner / research lead (future) | Maintains datasets, model versions, evaluation reports and limitations |
| Security lead | Threat model, incident response, key compromise response, independent validation |

Phase 1 implements five workspace roles. The legal/data-protection and platform-operator roles are organisational controls outside the application and must be documented in institutional agreements.

## 3. Lawful basis and permitted processing

- Development and testing in this repository use **synthetic data** only.
- Lawfully available **public intelligence** (for example public DNS, certificate transparency, public phishing-feed indicators) may be used when the collection method respects applicable law and the source's terms.
- Real personal data, victim reports, case files or financial records require documented authorisation. Do not load them into this Phase 1 build.
- Financial records may be processed only when the institution lawfully obtained them through authorised channels (for example a regulated entity's own records, a lawful production order or a supervised sandbox dataset). DHARMA TRACE does not access banks, payment systems or customer accounts.
- Prohibited purposes include unauthorised access, interception, surveillance or tracking of individuals, doxxing, harassment, automated accusation, sale of personal data, and any purpose that discriminates unlawfully.

## 4. Data classification and handling metadata

The draft handling schema (`standards/schemas/data-handling.schema.json`) defines the minimum metadata that must accompany evidence and intelligence records.

| Class | Typical content | Minimum handling |
| --- | --- | --- |
| `public` | Published advisories, public indicators | Integrity and provenance still required; sharing may be policy-controlled |
| `internal` | Workspace membership, non-public procedures | Workspace-only by default |
| `confidential` | Case evidence, victim reports, threat intelligence | Workspace-scoped; explicit roles; retention and jurisdiction recorded |
| `restricted` | Sensitive personal data, source identities, malware samples with live capability | Need-to-know access, stronger approval, sanitised exports, short retention |
| `financial_restricted` | Authorised transaction records and related account identifiers | Separate restricted environment, no cross-tenant sharing except case-scoped with legal approval; schema forbids `policy_controlled` sharing for this class in 0.1.0 |

Every record must state: classification, allowed jurisdictions, purpose, lawful-basis reference, retention days, sharing mode, whether personal data or financial data is present, allowed roles and free-text restrictions.

**Enforcement status:** the schema exists and is tested. The Phase 1 API does not store evidence or enforce these fields. Policy enforcement is a Phase 2+ requirement.

## 5. Jurisdiction and location

- Each workspace records a primary jurisdiction (ISO 3166-1 alpha-2). It is metadata today and has no automatic routing effect.
- Phase 1 stores all control-plane data in one PostgreSQL database. It does not enforce data residency.
- Before real institutional data is stored, deployment must pin storage to approved regions and document sub-processors, backups and access paths.
- Cross-border access or transfer requires a documented legal basis, handling metadata allowing the destination jurisdiction, and an audit record. This is a Phase 7 exchange control.
- The platform must not become a mechanism for circumventing local data-protection or mutual legal assistance requirements.

## 6. Tenant separation and access

- Application-level tenant scoping is mandatory on every query. PostgreSQL RLS is a second layer when the runtime role is not a superuser/owner bypass.
- Separate evidence storage and tenant-specific keys are required in Phase 2. Phase 1 already provisions a wrapped DEK per tenant.
- Access follows least privilege and the RBAC matrix. All roles require authentication. MFA is available for every user and is recommended before pilot.
- Access changes, invitations, role changes, MFA changes, session revocations, denied actions and key rotations are audited. Audit logs are workspace-scoped and separate per tenant.
- Platform operators must not have routine access to tenant content. Break-glass access, if ever required, must be logged, time-bound and approved by the institution; it is not implemented and must not be added as a silent backdoor.
- Access reviews should be run regularly by each institution owner and auditor.

## 7. Personal data and financial data

**Personal data**

- Minimise collection; avoid free-text victim narratives where structured fields suffice.
- Prefer pseudonymous identifiers where attribution to a person is not necessary for the investigative step.
- Separate observed indicators from identity assertions. The relationship schema sets `supports_identity_attribution: false` for 0.1.0, and inferred/hypothesis objects require human review state.
- Do not publish private personal information. Reports and exports must redact victim and uninvolved-party data.
- Data subject rights requests (access, correction, erasure) must be handled through the institution's legal process. No automated rights workflow exists in Phase 1. Deletion must respect legal holds and audit-retention duties.

**Financial data**

- Import only authorised records from the institution's lawful systems or supervised datasets.
- Never request or store online-banking credentials, card PINs, OTPs or access tokens for third-party financial accounts.
- Normalise to the minimum fields needed for pattern analysis; retain source references.
- Keep financial data in a separate restricted environment with separate access and audit records before Phase 4 goes live.
- Label pattern-detection outputs as algorithmic hypotheses requiring analyst review. Correlation is not proof of beneficiary identity or wrongdoing.

## 8. Retention, deletion and legal hold

- Phase 1 has no evidence or case data. Identity, membership and audit records remain until an institutional offboarding policy is defined.
- `retention_days` in handling metadata is a declaration, not an enforced timer.
- Before pilot, define retention schedules by data class and jurisdiction, automated expiry for transient data, legal-hold suspension, secure deletion and backup expiry.
- Do not hard-delete audit events to satisfy a deletion request without legal review: audit records may be needed for accountability and may be subject to retention duties. Use minimisation and access restriction where retention is required.
- No tenant offboarding workflow exists in Phase 1. It must include key destruction, storage deletion, backup handling, audit preservation decisions and a signed completion record.

## 9. Provenance, confidence and human review

- Evidence packages carry SHA-256 integrity, original-preservation flag and W3C PROV provenance.
- Intelligence objects carry kind (`observed`, `inferred`, `hypothesis`, `assessment`), verification state, confidence and mandatory assertion limits.
- Confidence always includes at least one limitation. Model-calibrated confidence requires a calibration version.
- Every relationship assertion requires at least one documented alternative hypothesis and a human-review state. Confirmed or rejected relationships require a reviewer reference and timestamp.
- A reviewer's confirmation applies only to the bounded assertion. It is not a finding of criminal identity or guilt.
- Reports must reference evidence identifiers and show confidence limitations. Reproducible reports must include the analytic method/version and model version where applicable.

## 10. AI and research governance

- No model is trained, evaluated or deployed in Phase 1. Research methodology and evaluation templates exist in `docs/RESEARCH-METHODOLOGY.md` and `docs/MODEL-EVALUATION.md`.
- Use a provider-independent model interface. External AI providers, if ever used, are optional and disabled by default; no data leaves the platform without explicit policy and institutional approval.
- Datasets must be synthetic, lawfully obtained or lawfully available public data, with documented provenance and licence. Do not train on leaked personal data or unauthorised case files.
- Models must be versioned with datasets, code, hyperparameters, seeds and evaluation reports. Reported metrics must come from executed evaluations, never invented.
- Conduct a data-protection impact assessment and bias assessment before using models on real data. Human review is mandatory for inferred, hypothesis-generating or decision-affecting outputs.
- NLP and multimodal extraction treat evidence text as untrusted data. Prompt injection and hidden instructions in evidence must not control tools or permissions.
- No automated criminal accusations, no person-level risk scores used as sole grounds for action, no biometric identification, no emotion inference.

## 11. Exchange and interoperability

- STIX 2.1 represents intelligence objects; W3C PROV represents provenance; TAXII 2.1 is the planned transport for Phase 7.
- All cross-tenant or cross-institution exchange must be explicit, purpose-bound, jurisdiction-aware and logged. Handling metadata travels with the object and is enforced at the gateway.
- No implicit sharing of personal, financial or victim data. De-confliction and minimisation must happen before release.
- Exchange logs are separate from routine access logs and must record what was shared, with whom, under which agreement and lawful basis, and when it was revoked.

## 12. Incident response and breach handling

On suspected compromise or data mishandling:

1. Contain: revoke sessions, suspend accounts or tenants if needed, and block the affected path.
2. Preserve: keep audit trails and server logs; run audit-chain verification and export the result to independent storage before changes.
3. Assess: scope affected tenants, keys and data classes; involve the institution's legal/data-protection officer.
4. Rotate: rotate tenant keys through the defined workflow, JWT secret, refresh sessions and, where relevant, the environment master key. Note that master-key rotation currently requires re-wrapping all tenant keys, which is not automated.
5. Notify: follow contractual and regulatory notification timelines; do not hide or delay notification.
6. Learn: update the threat model, tests and controls; record the post-incident review.

No incident-response drill has been run yet. Schedule one before pilot.

## 13. Governance review

- Review this document whenever a new phase adds a data category, third-party service, jurisdiction or model.
- Review access matrices, retention schedules and sub-processors at least annually and after any material change.
- Record decisions in ADRs; publish model evaluation summaries and known limitations with each research release.
- Open governance gaps to resolve before Phase 2/4/pilot: DPO contact and process, DPIA template, retention/erasure jobs, tenant export/offboarding, lawful-basis register, operator break-glass policy, and backup encryption/residency.
