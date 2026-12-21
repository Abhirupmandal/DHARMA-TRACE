"use client";

import { Suspense, useState, type FormEvent } from "react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";

import { AuthShell } from "@/components/AuthShell";
import { Notice, Spinner, errorMessage } from "@/components/ui";
import { apiFetch } from "@/lib/api";
import type { LoginResponse, TokenResponse } from "@/lib/types";

function LoginForm() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const [tenantSlug, setTenantSlug] = useState(searchParams.get("tenant") ?? "");
  const [email, setEmail] = useState(searchParams.get("email") ?? "");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [challengeToken, setChallengeToken] = useState<string | null>(null);
  const [code, setCode] = useState("");
  const [error, setError] = useState<unknown>(null);
  const [submitting, setSubmitting] = useState(false);

  async function handleCredentials(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const response = await apiFetch<LoginResponse>("/auth/login", {
        method: "POST",
        body: {
          tenant_slug: tenantSlug.trim().toLowerCase(),
          email: email.trim(),
          password,
        },
        csrf: false,
        retryOnUnauthorized: false,
      });
      if (response.mfa_required) {
        setChallengeToken(response.challenge_token);
        setPassword("");
        setCode("");
      } else {
        router.replace("/app");
      }
    } catch (caught) {
      setError(caught);
    } finally {
      setSubmitting(false);
    }
  }

  async function handleMfa(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!challengeToken) return;
    setError(null);
    setSubmitting(true);
    try {
      await apiFetch<TokenResponse>("/auth/mfa/verify", {
        method: "POST",
        body: { challenge_token: challengeToken, code: code.trim() },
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

  function resetToCredentials() {
    setChallengeToken(null);
    setCode("");
    setError(null);
    setPassword("");
  }

  if (challengeToken) {
    return (
      <div>
        <p className="eyebrow">Step 2 of 2 · Verification</p>
        <h1 className="mt-3 font-serif text-3xl font-semibold tracking-tight text-ink sm:text-4xl">Confirm it is you</h1>
        <p className="mt-3 text-sm leading-6 text-ink-600">
          Multi-factor authentication is active for <span className="font-semibold text-ink">{email.trim().toLowerCase()}</span> in{" "}
          <span className="font-mono text-[13px] text-ink">{tenantSlug.trim().toLowerCase()}</span>.
        </p>

        <form onSubmit={handleMfa} className="mt-7 space-y-5" noValidate>
          {error ? <Notice tone="red">{errorMessage(error)}</Notice> : null}

          <div>
            <label htmlFor="mfa-code" className="label">
              Authenticator code or recovery code
            </label>
            <input
              id="mfa-code"
              name="code"
              value={code}
              onChange={(event) => setCode(event.target.value)}
              className="input font-mono text-base tracking-[0.12em]"
              placeholder="123456 or XXXX-XXXX-XXXX"
              autoComplete="one-time-code"
              autoFocus
              required
              minLength={6}
              maxLength={32}
              aria-describedby="mfa-code-hint"
            />
            <p id="mfa-code-hint" className="field-hint">
              Enter the current 6-digit code from your authenticator app, or use one unused recovery code. The verification step expires in 5 minutes.
            </p>
          </div>

          <button type="submit" className="btn btn-primary w-full" disabled={submitting}>
            {submitting ? <Spinner /> : null}
            {submitting ? "Verifying…" : "Verify and enter workspace"}
          </button>
        </form>

        <button type="button" onClick={resetToCredentials} className="mt-5 text-sm font-semibold text-teal-700 underline decoration-teal-500/40 underline-offset-4 hover:text-teal-800">
          Use a different account
        </button>
      </div>
    );
  }

  return (
    <div>
      <p className="eyebrow">Institutional access</p>
      <h1 className="mt-3 font-serif text-3xl font-semibold tracking-tight text-ink sm:text-4xl">Sign in to your workspace</h1>
      <p className="mt-3 text-sm leading-6 text-ink-600">
        Use the workspace address your institution chose when it joined DHARMA TRACE.
      </p>

      <form onSubmit={handleCredentials} className="mt-7 space-y-5" noValidate>
        {error ? <Notice tone="red">{errorMessage(error)}</Notice> : null}

        <div>
          <label htmlFor="tenant-slug" className="label">
            Workspace address
          </label>
          <div className="flex rounded-md shadow-sm">
            <span className="inline-flex items-center rounded-l-md border border-r-0 border-paper-300 bg-paper-100 px-3 font-mono text-xs text-ink-500">
              /workspace/
            </span>
            <input
              id="tenant-slug"
              name="tenant_slug"
              value={tenantSlug}
              onChange={(event) => setTenantSlug(event.target.value)}
              className="input rounded-l-none font-mono"
              placeholder="your-institution"
              autoComplete="organization"
              autoCapitalize="none"
              spellCheck={false}
              required
              minLength={3}
              maxLength={63}
              disabled={submitting}
            />
          </div>
        </div>

        <div>
          <label htmlFor="email" className="label">
            Work email
          </label>
          <input
            id="email"
            name="email"
            type="email"
            value={email}
            onChange={(event) => setEmail(event.target.value)}
            className="input"
            placeholder="name@institution.org"
            autoComplete="username"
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
              name="password"
              type={showPassword ? "text" : "password"}
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              className="input pr-20"
              placeholder="Your password"
              autoComplete="current-password"
              required
              disabled={submitting}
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
        </div>

        <button type="submit" className="btn btn-primary w-full" disabled={submitting}>
          {submitting ? <Spinner /> : null}
          {submitting ? "Checking credentials…" : "Continue"}
        </button>
      </form>

      <p className="mt-6 text-center text-sm text-ink-600">
        New institution?{" "}
        <Link href="/register" className="link">
          Create a workspace
        </Link>
      </p>

      <div className="mt-8 rounded-md border border-paper-300 bg-paper-50 px-4 py-3 text-xs leading-5 text-ink-500">
        Five failed password attempts lock the account for 15 minutes. Repeated attempts from one network are rate-limited.
      </div>
    </div>
  );
}

export default function LoginPage() {
  return (
    <AuthShell
      asideLabel="Controlled access"
      asideTitle="Every action starts with a verified identity."
      asideBody="Sign in to a single institutional workspace. Your role is checked on the server for every request, and every security-relevant action is written to that workspace's audit chain."
      points={[
        "Workspace-scoped sessions with rotating refresh tokens",
        "Optional TOTP multi-factor authentication and recovery codes",
        "No cross-workspace browsing or implicit data sharing",
      ]}
    >
      <Suspense fallback={null}>
        <LoginForm />
      </Suspense>
    </AuthShell>
  );
}
