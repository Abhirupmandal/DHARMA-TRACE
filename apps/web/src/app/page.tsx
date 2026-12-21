import Link from "next/link";

import { BrandLockup } from "@/components/Brand";

const FOUNDATIONS = [
  {
    number: "01",
    title: "Verified institutional boundaries",
    body: "Every request carries one tenant identity. Membership and role are checked on the server for each action, and tenant data is scoped by the application before PostgreSQL row-level security adds a second layer.",
  },
  {
    number: "02",
    title: "Accountability by construction",
    body: "Security-relevant actions append to a per-tenant SHA-256 hash chain. Each event links to the previous one, and anyone with audit permission can recompute the chain to detect tampering.",
  },
  {
    number: "03",
    title: "Evidence-ready foundations",
    body: "Each institution gets a wrapped AES-256-GCM data-encryption key, separate from every other institution. Phase 1 stores no evidence yet; Phase 2 will build ingestion, chain of custody and provenance on these keys.",
  },
];

const ARCHITECTURE_LAYERS = [
  {
    layer: "Institutional workspace",
    detail: "Next.js and TypeScript. Overview, membership, audit and security screens with explicit permission states.",
    status: "Phase 1 · implemented",
    live: true,
  },
  {
    layer: "Control plane",
    detail: "FastAPI, SQLAlchemy, PostgreSQL. Identity, MFA, RBAC, invitations, sessions, tenant keys and audit.",
    status: "Phase 1 · implemented",
    live: true,
  },
  {
    layer: "Standards and schemas",
    detail: "STIX 2.1, TAXII 2.1 and W3C PROV anchor the evidence and intelligence contracts. Draft schemas and examples are in the repository.",
    status: "Drafts published",
    live: true,
  },
  {
    layer: "Evidence environment",
    detail: "Isolated per-tenant evidence storage, original-file preservation, metadata extraction, chain of custody and timeline reconstruction.",
    status: "Phase 2 · planned",
    live: false,
  },
  {
    layer: "Intelligence, financial and campaign services",
    detail: "Infrastructure enrichment, authorised transaction analysis, entity resolution, clustering and cross-case correlation with human review.",
    status: "Phases 3–5 · planned",
    live: false,
  },
  {
    layer: "Research and exchange",
    detail: "Versioned models, calibrated confidence, explainability, policy-controlled intelligence exchange and controlled pilot preparation.",
    status: "Phases 6–10 · planned",
    live: false,
  },
];

export default function HomePage() {
  return (
    <div className="min-h-screen bg-paper">
      <header className="border-b border-paper-300 bg-paper-50/90">
        <div className="mx-auto flex max-w-6xl items-center justify-between px-5 py-4 sm:px-8">
          <BrandLockup />
          <nav className="flex items-center gap-2" aria-label="Account">
            <Link href="/login" className="btn btn-ghost btn-sm">
              Sign in
            </Link>
            <Link href="/register" className="btn btn-primary btn-sm">
              Create workspace
            </Link>
          </nav>
        </div>
      </header>

      <main>
        <section className="relative overflow-hidden border-b border-paper-300">
          <div className="pointer-events-none absolute inset-0 bg-[linear-gradient(to_right,rgba(18,32,51,0.045)_1px,transparent_1px),linear-gradient(to_bottom,rgba(18,32,51,0.045)_1px,transparent_1px)] bg-[size:44px_44px] [mask-image:linear-gradient(to_bottom,black,transparent_92%)]" aria-hidden="true" />
          <div className="relative mx-auto grid max-w-6xl gap-12 px-5 py-16 sm:px-8 sm:py-24 lg:grid-cols-[1.15fr_0.85fr] lg:items-center">
            <div>
              <p className="eyebrow">Independent cybercrime intelligence initiative · India</p>
              <h1 className="mt-5 max-w-3xl font-serif text-4xl font-semibold leading-[1.08] tracking-tight text-ink sm:text-6xl">
                Evidence-backed intelligence.
                <span className="block text-teal-700">Built for scrutiny.</span>
              </h1>
              <p className="mt-6 max-w-2xl text-base leading-7 text-ink-600 sm:text-lg">
                DHARMA TRACE is an investigation-support platform for legitimate institutions. It preserves provenance, separates observed facts from inference, and keeps every finding open to human review.
              </p>
              <div className="mt-8 flex flex-wrap items-center gap-3">
                <Link href="/register" className="btn btn-primary px-5">
                  Create an institution workspace
                </Link>
                <Link href="/login" className="btn btn-secondary px-5">
                  Sign in to the workspace
                </Link>
              </div>
              <div className="mt-7 flex flex-wrap gap-x-6 gap-y-2 font-mono text-[11px] uppercase tracking-[0.12em] text-ink-500">
                <span>Phase 1 available now</span>
                <span aria-hidden="true">/</span>
                <span>Tenant isolation</span>
                <span aria-hidden="true">/</span>
                <span>Audit hash chain</span>
                <span aria-hidden="true">/</span>
                <span>Apache-2.0</span>
              </div>
            </div>

            <aside className="card overflow-hidden shadow-lift" aria-label="Phase 1 status">
              <div className="flex items-center justify-between border-b border-paper-300 bg-ink-900 px-5 py-3.5 text-paper-50">
                <span className="font-mono text-[10px] font-semibold uppercase tracking-[0.18em] text-teal-100">Build status</span>
                <span className="rounded border border-teal-100/25 bg-teal-100/10 px-2 py-0.5 font-mono text-[10px] uppercase tracking-wider text-teal-50">Phase 1</span>
              </div>
              <div className="space-y-4 p-5 sm:p-6">
                <div>
                  <p className="font-serif text-2xl font-semibold text-ink">Identity, security and tenant isolation</p>
                  <p className="mt-2 text-sm leading-6 text-ink-600">
                    The first working layer of the platform. It secures the path before any evidence is stored.
                  </p>
                </div>
                <ul className="space-y-2.5 border-t border-paper-200 pt-4 text-sm text-ink-700">
                  {[
                    "Institution-owned workspaces with isolated data scope",
                    "Argon2id sign-in, TOTP MFA and single-use recovery codes",
                    "Server-side RBAC and attribute checks",
                    "Rotating refresh tokens with reuse detection",
                    "Per-tenant wrapped encryption keys",
                    "SHA-256 chained, tenant-scoped audit log",
                  ].map((item) => (
                    <li key={item} className="flex gap-2.5">
                      <svg viewBox="0 0 18 18" className="mt-0.5 h-4 w-4 shrink-0 text-teal-600" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true">
                        <path d="m3.5 9.2 3.4 3.4 7.6-7.4" strokeLinecap="round" strokeLinejoin="round" />
                      </svg>
                      <span>{item}</span>
                    </li>
                  ))}
                </ul>
                <p className="rounded-md border border-amber-100 bg-amber-50 px-3 py-2.5 text-xs leading-5 text-amber-700">
                  Evidence ingestion, intelligence enrichment and AI research are later phases. They are not available in this build.
                </p>
              </div>
            </aside>
          </div>
        </section>

        <section className="border-b border-paper-300 bg-paper-50">
          <div className="mx-auto max-w-6xl px-5 py-16 sm:px-8 sm:py-20">
            <div className="max-w-2xl">
              <p className="eyebrow">What Phase 1 establishes</p>
              <h2 className="mt-3 font-serif text-3xl font-semibold tracking-tight text-ink sm:text-4xl">
                Trust has to start before the first case file.
              </h2>
              <p className="mt-4 text-sm leading-7 text-ink-600 sm:text-base">
                An intelligence platform is only as credible as its weakest boundary. Phase 1 makes those boundaries explicit, testable and visible to the institutions that rely on them.
              </p>
            </div>

            <div className="mt-10 grid gap-5 md:grid-cols-3">
              {FOUNDATIONS.map((item) => (
                <article key={item.number} className="card p-6">
                  <p className="font-mono text-xs font-semibold tracking-[0.16em] text-teal-600">{item.number}</p>
                  <h3 className="mt-4 font-serif text-xl font-semibold leading-snug text-ink">{item.title}</h3>
                  <p className="mt-3 text-sm leading-6 text-ink-600">{item.body}</p>
                </article>
              ))}
            </div>
          </div>
        </section>

        <section className="border-b border-paper-300">
          <div className="mx-auto max-w-6xl px-5 py-16 sm:px-8 sm:py-20">
            <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
              <div className="max-w-2xl">
                <p className="eyebrow">Architecture at a glance</p>
                <h2 className="mt-3 font-serif text-3xl font-semibold tracking-tight text-ink sm:text-4xl">
                  Built in controlled phases, not one large leap.
                </h2>
              </div>
              <p className="max-w-xs text-xs leading-5 text-ink-500">
                Implemented means present in this repository and exercised by automated tests. Planned means not built.
              </p>
            </div>

            <div className="card mt-8 divide-y divide-paper-200 overflow-hidden">
              {ARCHITECTURE_LAYERS.map((row) => (
                <div key={row.layer} className="grid gap-2 px-5 py-5 sm:grid-cols-[220px_minmax(0,1fr)_170px] sm:items-start sm:gap-6 sm:px-6">
                  <h3 className="font-serif text-lg font-semibold text-ink">{row.layer}</h3>
                  <p className="text-sm leading-6 text-ink-600">{row.detail}</p>
                  <div className="sm:text-right">
                    <span
                      className={`pill ${
                        row.live
                          ? "border-teal-100 bg-teal-50 text-teal-700"
                          : "border-paper-300 bg-paper-100 text-ink-500"
                      }`}
                    >
                      {row.status}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </section>

        <section className="bg-ink-900 text-paper-100">
          <div className="mx-auto grid max-w-6xl gap-10 px-5 py-16 sm:px-8 sm:py-20 lg:grid-cols-[0.9fr_1.1fr]">
            <div>
              <p className="font-mono text-[11px] font-semibold uppercase tracking-[0.18em] text-teal-100">Boundaries we hold</p>
              <h2 className="mt-3 font-serif text-3xl font-semibold leading-tight text-paper-50 sm:text-4xl">
                Investigation support, not accusation machinery.
              </h2>
              <p className="mt-4 max-w-md text-sm leading-7 text-paper-300/80">
                DHARMA TRACE is not a government agency or a law-enforcement authority. It does not access bank systems, intercept communications, track people or automate accusations.
              </p>
            </div>
            <div className="grid gap-4 sm:grid-cols-2">
              {[
                ["Provenance first", "Every finding must show its source and handling history."],
                ["Observed versus inferred", "Relationships are labelled by how they were produced."],
                ["Human review", "AI output never proves identity, guilt or criminal conduct."],
                ["Lawful data only", "Development uses synthetic data and lawfully available public intelligence."],
              ].map(([title, body]) => (
                <div key={title} className="rounded-lg border border-white/10 bg-white/[0.035] p-5">
                  <h3 className="font-serif text-lg font-semibold text-paper-50">{title}</h3>
                  <p className="mt-2 text-sm leading-6 text-paper-300/70">{body}</p>
                </div>
              ))}
            </div>
          </div>
        </section>
      </main>

      <footer className="border-t border-paper-300 bg-paper-50">
        <div className="mx-auto flex max-w-6xl flex-col gap-3 px-5 py-7 text-xs text-ink-500 sm:flex-row sm:items-center sm:justify-between sm:px-8">
          <p>DHARMA TRACE · Independent cybercrime intelligence technology initiative · India</p>
          <p className="font-mono uppercase tracking-[0.12em]">Apache-2.0 · Phase 1 reference build</p>
        </div>
      </footer>
    </div>
  );
}
