"use client";

import { useState, type FormEvent } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";

import { AuthShell } from "@/components/AuthShell";
import { Notice, Spinner, errorMessage } from "@/components/ui";
import { apiFetch } from "@/lib/api";
import type { TokenResponse } from "@/lib/types";

const JURISDICTIONS = [
  ["IN", "India"],
  ["SG", "Singapore"],
  ["GB", "United Kingdom"],
  ["US", "United States"],
  ["AE", "United Arab Emirates"],
  ["AU", "Australia"],
  ["CA", "Canada"],
  ["DE", "Germany"],
  ["FR", "France"],
  ["JP", "Japan"],
];

function slugify(value: string): string {
  return value
    .toLowerCase()
    .normalize("NFKD")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 63);
}

export default function RegisterPage() {
  const router = useRouter();
  const [organizationName, setOrganizationName] = useState("");
  const [slug, setSlug] = useState("");
  const [slugEdited, setSlugEdited] = useState(false);
  const [jurisdiction, setJurisdiction] = useState("IN");
  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [clientError, setClientError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  function onOrganizationChange(value: string) {
    setOrganizationName(value);
    if (!slugEdited) setSlug(slugify(value));
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    setClientError(null);
    if (password !== confirmPassword) {
      setClientError("The two passwords do not match.");
      return;
    }
    if (!/^[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])$/.test(slug)) {
      setClientError("Workspace address must be 3–63 lowercase letters, numbers or hyphens, and start and end with a letter or number.");
      return;
    }
    setSubmitting(true);
    try {
      await apiFetch<TokenResponse>("/auth/register-organization", {
        method: "POST",
        body: {
          organization_name: organizationName.trim(),
          tenant_slug: slug,
          jurisdiction,
          full_name: fullName.trim(),
          email: email.trim(),
          password,
        },
        csrf: false,
        retryOnUnauthorized: false,
      });
      router.replace("/app");
    } catch (caught) {
      setError(caught);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <AuthShell
      asideLabel="Institution onboarding"
      asideTitle="Create a workspace that belongs to your institution alone."
      asideBody="Each workspace receives its own encryption key, its own audit chain and its own access list. The owner account is created first and can invite the rest of the team."
      points={[
        "AES-256-GCM data-encryption key wrapped per workspace",
        "Argon2id password hashing and server-side role checks",
        "Every member action recorded in a tamper-evident audit log",
      ]}
    >
      <div>
        <p className="eyebrow">New institution</p>
        <h1 className="mt-3 font-serif text-3xl font-semibold tracking-tight text-ink sm:text-4xl">Create your workspace</h1>
        <p className="mt-3 text-sm leading-6 text-ink-600">
          You will be the organisation owner for this workspace. You can invite administrators, analysts, reviewers and auditors afterwards.
        </p>

        <form onSubmit={handleSubmit} className="mt-7 space-y-5" noValidate>
          {error ? <Notice tone="red">{errorMessage(error)}</Notice> : null}
          {clientError ? <Notice tone="red">{clientError}</Notice> : null}

          <div>
            <label htmlFor="organization-name" className="label">
              Institution name
            </label>
            <input
              id="organization-name"
              value={organizationName}
              onChange={(event) => onOrganizationChange(event.target.value)}
              className="input"
              placeholder="Example Financial Intelligence Unit"
              autoComplete="organization"
              required
              minLength={2}
              maxLength={200}
              disabled={submitting}
            />
          </div>

          <div className="grid gap-5 sm:grid-cols-2">
            <div>
              <label htmlFor="tenant-slug" className="label">
                Workspace address
              </label>
              <input
                id="tenant-slug"
                value={slug}
                onChange={(event) => {
                  setSlugEdited(true);
                  setSlug(event.target.value.toLowerCase());
                }}
                className="input font-mono"
                placeholder="example-fiu"
                autoCapitalize="none"
                spellCheck={false}
                required
                minLength={3}
                maxLength={63}
                disabled={submitting}
                aria-describedby="tenant-slug-hint"
              />
              <p id="tenant-slug-hint" className="field-hint">
                Lowercase letters, numbers and hyphens. Used at sign-in.
              </p>
            </div>
            <div>
              <label htmlFor="jurisdiction" className="label">
                Primary jurisdiction
              </label>
              <select
                id="jurisdiction"
                value={jurisdiction}
                onChange={(event) => setJurisdiction(event.target.value)}
                className="input"
                disabled={submitting}
              >
                {JURISDICTIONS.map(([code, label]) => (
                  <option key={code} value={code}>
                    {label} ({code})
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div>
            <label htmlFor="full-name" className="label">
              Your full name
            </label>
            <input
              id="full-name"
              value={fullName}
              onChange={(event) => setFullName(event.target.value)}
              className="input"
              placeholder="Asha Rao"
              autoComplete="name"
              required
              minLength={2}
              maxLength={200}
              disabled={submitting}
            />
          </div>

          <div>
            <label htmlFor="email" className="label">
              Work email
            </label>
            <input
              id="email"
              type="email"
              value={email}
              onChange={(event) => setEmail(event.target.value)}
              className="input"
              placeholder="name@institution.org"
              autoComplete="email"
              autoCapitalize="none"
              spellCheck={false}
              required
              disabled={submitting}
            />
          </div>

          <div>
            <label htmlFor="password" className="label">
              Password
            </label>
            <div className="relative">
              <input
                id="password"
                type={showPassword ? "text" : "password"}
                value={password}
                onChange={(event) => setPassword(event.target.value)}
                className="input pr-20"
                placeholder="At least 12 characters"
                autoComplete="new-password"
                required
                disabled={submitting}
                aria-describedby="password-hint"
              />
              <button
                type="button"
                onClick={() => setShowPassword((value) => !value)}
                className="absolute inset-y-0 right-0 rounded-r-md px-3 text-xs font-semibold text-ink-500 hover:text-ink"
                aria-label={showPassword ? "Hide password" : "Show password"}
                aria-pressed={showPassword}
              >
                {showPassword ? "Hide" : "Show"}
              </button>
            </div>
            <p id="password-hint" className="field-hint">
              At least 12 characters. A multi-word passphrase works well. Do not use your name or email address.
            </p>
          </div>

          <div>
            <label htmlFor="confirm-password" className="label">
              Confirm password
            </label>
            <input
              id="confirm-password"
              type={showPassword ? "text" : "password"}
              value={confirmPassword}
              onChange={(event) => setConfirmPassword(event.target.value)}
              className="input"
              placeholder="Repeat your password"
              autoComplete="new-password"
              required
              disabled={submitting}
            />
          </div>

          <button type="submit" className="btn btn-primary w-full" disabled={submitting}>
            {submitting ? <Spinner /> : null}
            {submitting ? "Creating workspace…" : "Create institution workspace"}
          </button>
        </form>

        <p className="mt-6 text-center text-sm text-ink-600">
          Already have a workspace?{" "}
          <Link href="/login" className="link">
            Sign in
          </Link>
        </p>
      </div>
    </AuthShell>
  );
}
