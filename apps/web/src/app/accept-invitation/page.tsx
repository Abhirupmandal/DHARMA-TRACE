"use client";

import { Suspense, useState, type FormEvent } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { AuthShell } from "@/components/AuthShell";
import { Notice, Spinner, errorMessage } from "@/components/ui";
import { apiFetch } from "@/lib/api";
import type { AcceptInvitationResponse } from "@/lib/types";

function AcceptInvitationForm() {
  const searchParams = useSearchParams();
  const token = searchParams.get("token") ?? "";
  const [fullName, setFullName] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [submitting, setSubmitting] = useState(false);
  const [accepted, setAccepted] = useState<AcceptInvitationResponse | null>(null);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const response = await apiFetch<AcceptInvitationResponse>("/auth/accept-invitation", {
        method: "POST",
        body: { token, full_name: fullName.trim() || null, password },
        csrf: false,
        retryOnUnauthorized: false,
      });
      setAccepted(response);
      setPassword("");
    } catch (caught) {
      setError(caught);
    } finally {
      setSubmitting(false);
    }
  }

  if (!token) {
    return (
      <div>
        <p className="eyebrow">Invitation</p>
        <h1 className="mt-3 font-serif text-3xl font-semibold tracking-tight text-ink sm:text-4xl">Invitation link is incomplete</h1>
        <div className="mt-6">
          <Notice tone="amber" title="No invitation token was found">
            Open the full link from your invitation message, or ask a workspace administrator to send a new invitation.
          </Notice>
        </div>
        <p className="mt-6 text-sm text-ink-600">
          Already have access?{" "}
          <Link href="/login" className="link">
            Sign in
          </Link>
        </p>
      </div>
    );
  }

  if (accepted) {
    return (
      <div>
        <p className="eyebrow">Invitation accepted</p>
        <h1 className="mt-3 font-serif text-3xl font-semibold tracking-tight text-ink sm:text-4xl">You have joined the workspace</h1>
        <div className="mt-6">
          <Notice tone="green" title="Membership is active">
            Sign in to workspace{" "}
            <span className="font-mono font-semibold">{accepted.tenant_slug}</span> with the email address that received the invitation. If the account already had multi-factor authentication, it will be required at sign-in.
          </Notice>
        </div>
        <Link
          href={`/login?tenant=${encodeURIComponent(accepted.tenant_slug)}`}
          className="btn btn-primary mt-6 w-full"
        >
          Continue to sign in
        </Link>
      </div>
    );
  }

  return (
    <div>
      <p className="eyebrow">Invitation</p>
      <h1 className="mt-3 font-serif text-3xl font-semibold tracking-tight text-ink sm:text-4xl">Join your institution workspace</h1>
      <p className="mt-3 text-sm leading-6 text-ink-600">
        Your invitation is tied to the email address that received it. A new account needs your full name and a new password. An existing DHARMA TRACE account needs its current password.
      </p>

      <form onSubmit={handleSubmit} className="mt-7 space-y-5" noValidate>
        {error ? <Notice tone="red">{errorMessage(error)}</Notice> : null}

        <div>
          <label htmlFor="full-name" className="label">
            Full name <span className="font-normal normal-case tracking-normal text-ink-500">(new accounts)</span>
          </label>
          <input
            id="full-name"
            value={fullName}
            onChange={(event) => setFullName(event.target.value)}
            className="input"
            placeholder="Meera Nair"
            autoComplete="name"
            maxLength={200}
            disabled={submitting}
          />
        </div>

        <div>
          <label htmlFor="password" className="label">
            {fullName.trim() ? "Choose a password" : "Password (current, if you already have an account)"}
          </label>
          <div className="relative">
            <input
              id="password"
              type={showPassword ? "text" : "password"}
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              className="input pr-20"
              placeholder="At least 12 characters for a new account"
              autoComplete="new-password"
              required
              disabled={submitting}
              aria-describedby="accept-password-hint"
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
          <p id="accept-password-hint" className="field-hint">
            Invitations expire after 72 hours and can be used once. If you already have an account, its password is checked and your existing workspace is not changed.
          </p>
        </div>

        <button type="submit" className="btn btn-primary w-full" disabled={submitting}>
          {submitting ? <Spinner /> : null}
          {submitting ? "Accepting invitation…" : "Accept invitation"}
        </button>
      </form>
    </div>
  );
}

export default function AcceptInvitationPage() {
  return (
    <AuthShell
      asideLabel="Controlled onboarding"
      asideTitle="Join a workspace without weakening its boundary."
      asideBody="Invitations are single-use, time-limited and bound to one email address. Existing accounts must confirm their password; membership in one workspace never grants access to another."
      points={[
        "One-time tokens, stored only as SHA-256 hashes",
        "Membership starts with the role chosen by the inviter",
        "Every acceptance is recorded in the workspace audit chain",
      ]}
    >
      <Suspense fallback={null}>
        <AcceptInvitationForm />
      </Suspense>
    </AuthShell>
  );
}
