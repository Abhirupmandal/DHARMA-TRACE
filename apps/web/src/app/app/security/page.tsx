"use client";

import { useCallback, useEffect, useState, type FormEvent } from "react";

import { useSession } from "@/components/SessionProvider";
import { Badge, EmptyState, ErrorState, LoadingBlock, Notice, PageHeader, Spinner, errorMessage } from "@/components/ui";
import { apiFetch } from "@/lib/api";
import { ROLE_DESCRIPTIONS, ROLE_LABELS, formatDateTime, shortId } from "@/lib/format";
import type { MfaActivate, MfaEnroll, SessionInfo, TenantKey } from "@/lib/types";

function amrLabel(amr: string[]): string {
  const labels: Record<string, string> = {
    pwd: "Password",
    otp: "Authenticator",
    recovery: "Recovery code",
  };
  return amr.map((item) => labels[item] ?? item).join(" + ") || "Unknown";
}

export default function SecurityPage() {
  const { me, reload } = useSession();

  const [mfaEnrollment, setMfaEnrollment] = useState<MfaEnroll | null>(null);
  const [mfaCode, setMfaCode] = useState("");
  const [mfaBusy, setMfaBusy] = useState(false);
  const [mfaError, setMfaError] = useState<unknown>(null);
  const [mfaMessage, setMfaMessage] = useState<string | null>(null);
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [copied, setCopied] = useState<"secret" | "recovery" | null>(null);

  const [disablePassword, setDisablePassword] = useState("");
  const [disableCode, setDisableCode] = useState("");
  const [disableBusy, setDisableBusy] = useState(false);
  const [disableError, setDisableError] = useState<unknown>(null);

  const [sessions, setSessions] = useState<SessionInfo[]>([]);
  const [sessionsLoading, setSessionsLoading] = useState(true);
  const [sessionsError, setSessionsError] = useState<unknown>(null);
  const [sessionsMessage, setSessionsMessage] = useState<string | null>(null);
  const [revokingId, setRevokingId] = useState<string | null>(null);

  const [keys, setKeys] = useState<TenantKey[]>([]);
  const [keysLoading, setKeysLoading] = useState(true);
  const [keysError, setKeysError] = useState<unknown>(null);
  const [keysMessage, setKeysMessage] = useState<string | null>(null);
  const [confirmRotate, setConfirmRotate] = useState(false);
  const [rotating, setRotating] = useState(false);

  const canRotate = me?.permissions.includes("tenant.key.rotate") ?? false;

  const loadSessions = useCallback(async () => {
    setSessionsLoading(true);
    setSessionsError(null);
    try {
      setSessions(await apiFetch<SessionInfo[]>("/auth/sessions"));
    } catch (caught) {
      setSessionsError(caught);
    } finally {
      setSessionsLoading(false);
    }
  }, []);

  const loadKeys = useCallback(async () => {
    setKeysLoading(true);
    setKeysError(null);
    try {
      setKeys(await apiFetch<TenantKey[]>("/tenants/current/keys"));
    } catch (caught) {
      setKeysError(caught);
    } finally {
      setKeysLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadSessions();
    void loadKeys();
  }, [loadSessions, loadKeys]);

  async function copyText(kind: "secret" | "recovery", text: string) {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(kind);
      window.setTimeout(() => setCopied(null), 2500);
    } catch {
      setCopied(null);
    }
  }

  async function startEnrollment() {
    setMfaError(null);
    setMfaMessage(null);
    setMfaBusy(true);
    try {
      const enrollment = await apiFetch<MfaEnroll>("/auth/mfa/enroll", { method: "POST" });
      setMfaEnrollment(enrollment);
      setMfaCode("");
    } catch (caught) {
      setMfaError(caught);
    } finally {
      setMfaBusy(false);
    }
  }

  async function activateMfa(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setMfaError(null);
    setMfaMessage(null);
    setMfaBusy(true);
    try {
      const result = await apiFetch<MfaActivate>("/auth/mfa/activate", {
        method: "POST",
        body: { code: mfaCode.trim() },
      });
      setRecoveryCodes(result.recovery_codes);
      setMfaEnrollment(null);
      setMfaCode("");
      await reload();
      setMfaMessage("Multi-factor authentication is active for your account.");
    } catch (caught) {
      setMfaError(caught);
    } finally {
      setMfaBusy(false);
    }
  }

  async function disableMfa(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setDisableError(null);
    setMfaError(null);
    setMfaMessage(null);
    setDisableBusy(true);
    try {
      await apiFetch("/auth/mfa/disable", {
        method: "POST",
        body: { password: disablePassword, code: disableCode.trim() },
      });
      setDisablePassword("");
      setDisableCode("");
      setRecoveryCodes(null);
      await reload();
      setMfaMessage("Multi-factor authentication is disabled. Your other sessions were revoked.");
    } catch (caught) {
      setDisableError(caught);
    } finally {
      setDisableBusy(false);
    }
  }

  async function revokeSession(session: SessionInfo) {
    setRevokingId(session.id);
    setSessionsError(null);
    setSessionsMessage(null);
    try {
      await apiFetch(`/auth/sessions/${session.id}`, { method: "DELETE" });
      await loadSessions();
      setSessionsMessage("Session revoked. Any access or refresh token from that session is now rejected.");
    } catch (caught) {
      setSessionsError(caught);
    } finally {
      setRevokingId(null);
    }
  }

  async function rotateKey() {
    setRotating(true);
    setKeysError(null);
    setKeysMessage(null);
    try {
      const created = await apiFetch<TenantKey>("/tenants/current/keys/rotate", { method: "POST" });
      setConfirmRotate(false);
      await loadKeys();
      setKeysMessage(
        `Key version ${created.version} is now active. Version ${created.version - 1} is retained for decryption. Because Phase 1 stores no evidence, no payload re-encryption job ran.`,
      );
    } catch (caught) {
      setKeysError(caught);
    } finally {
      setRotating(false);
    }
  }

  if (!me) return null;

  const activeKey = keys.find((key) => key.status === "active") ?? keys[0];

  return (
    <div className="space-y-7">
      <PageHeader
        eyebrow="Account security"
        title="Security"
        description="Your sign-in protections, active sessions and the workspace encryption keys. Changes here are written to the audit chain."
        actions={
          <>
            <Badge tone={me.user.mfa_enabled ? "green" : "amber"}>
              MFA {me.user.mfa_enabled ? "enabled" : "not enabled"}
            </Badge>
            <Badge tone="neutral">{me.session.amr.includes("otp") || me.session.amr.includes("recovery") ? "MFA session" : "Password session"}</Badge>
          </>
        }
      />

      <div className="grid gap-5 xl:grid-cols-[1.05fr_0.95fr]">
        <section className="card p-6" aria-labelledby="mfa-heading">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <p className="eyebrow">Account protection</p>
              <h2 id="mfa-heading" className="mt-2 font-serif text-2xl font-semibold text-ink">
                Multi-factor authentication
              </h2>
            </div>
            {me.user.mfa_enabled ? <Badge tone="green">Active</Badge> : <Badge tone="amber">Recommended</Badge>}
          </div>

          <p className="mt-2 text-sm leading-6 text-ink-600">
            Add a time-based one-time password (TOTP) from an authenticator app. Recovery codes are shown once at activation and can replace the app code when needed.
          </p>

          <div className="mt-4 space-y-3">
            {mfaMessage ? <Notice tone="green">{mfaMessage}</Notice> : null}
            {mfaError ? <Notice tone="red">{errorMessage(mfaError)}</Notice> : null}
          </div>

          {recoveryCodes ? (
            <div className="mt-4 rounded-md border border-amber-100 bg-amber-50 p-4" role="status">
              <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
                <div>
                  <p className="text-sm font-semibold text-amber-700">Save these recovery codes now</p>
                  <p className="mt-1 text-xs leading-5 text-amber-700">
                    Each code works once. They are not shown again. Store them offline, separately from your password.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => void copyText("recovery", recoveryCodes.join("\n"))}
                  className="btn btn-secondary btn-sm shrink-0"
                >
                  {copied === "recovery" ? "Copied" : "Copy codes"}
                </button>
              </div>
              <ul className="mt-3 grid gap-2 font-mono text-xs text-ink sm:grid-cols-2">
                {recoveryCodes.map((code) => (
                  <li key={code} className="rounded border border-amber-100 bg-white px-2.5 py-1.5 tracking-wider">
                    {code}
                  </li>
                ))}
              </ul>
              <button
                type="button"
                onClick={() => setRecoveryCodes(null)}
                className="mt-3 text-xs font-semibold text-amber-700 underline underline-offset-4 hover:text-amber-800"
              >
                I have stored these codes
              </button>
            </div>
          ) : null}

          {me.user.mfa_enabled ? (
            <form onSubmit={disableMfa} className="mt-5 space-y-4 border-t border-paper-200 pt-5" noValidate>
              <div>
                <p className="text-sm font-semibold text-ink">Disable MFA</p>
                <p className="mt-1 text-xs leading-5 text-ink-500">
                  Confirm with your password and a current authenticator or recovery code. Disabling MFA revokes your other sessions in this workspace.
                </p>
              </div>
              {disableError ? <Notice tone="red">{errorMessage(disableError)}</Notice> : null}
              <div className="grid gap-4 sm:grid-cols-2">
                <div>
                  <label htmlFor="disable-password" className="label">
                    Password
                  </label>
                  <input
                    id="disable-password"
                    type="password"
                    value={disablePassword}
                    onChange={(event) => setDisablePassword(event.target.value)}
                    className="input"
                    autoComplete="current-password"
                    required
                    disabled={disableBusy}
                  />
                </div>
                <div>
                  <label htmlFor="disable-code" className="label">
                    Code
                  </label>
                  <input
                    id="disable-code"
                    value={disableCode}
                    onChange={(event) => setDisableCode(event.target.value)}
                    className="input font-mono"
                    placeholder="123456 or recovery code"
                    autoComplete="one-time-code"
                    required
                    minLength={6}
                    disabled={disableBusy}
                  />
                </div>
              </div>
              <button type="submit" className="btn btn-secondary" disabled={disableBusy}>
                {disableBusy ? <Spinner /> : null}
                {disableBusy ? "Disabling…" : "Disable multi-factor authentication"}
              </button>
            </form>
          ) : mfaEnrollment ? (
            <div className="mt-5 space-y-4 border-t border-paper-200 pt-5">
              <div>
                <p className="text-sm font-semibold text-ink">1. Add this key to your authenticator app</p>
                <p className="mt-1 text-xs leading-5 text-ink-500">
                  Choose “Enter a setup key” in your app, then paste the key below. The account label is your email address and the issuer is DHARMA TRACE.
                </p>
              </div>
              <div>
                <label htmlFor="mfa-secret" className="label">
                  Setup key
                </label>
                <div className="flex gap-2">
                  <input id="mfa-secret" readOnly value={mfaEnrollment.secret} className="input font-mono text-xs" onFocus={(event) => event.target.select()} />
                  <button type="button" onClick={() => void copyText("secret", mfaEnrollment.secret)} className="btn btn-secondary btn-sm shrink-0">
                    {copied === "secret" ? "Copied" : "Copy"}
                  </button>
                </div>
              </div>

              <form onSubmit={activateMfa} className="space-y-3 border-t border-paper-200 pt-4" noValidate>
                <div>
                  <label htmlFor="activation-code" className="label">
                    2. Enter the 6-digit code from the app
                  </label>
                  <input
                    id="activation-code"
                    value={mfaCode}
                    onChange={(event) => setMfaCode(event.target.value)}
                    className="input max-w-[220px] font-mono text-base tracking-[0.14em]"
                    placeholder="123456"
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    required
                    minLength={6}
                    maxLength={6}
                    disabled={mfaBusy}
                  />
                </div>
                <div className="flex flex-wrap gap-2">
                  <button type="submit" className="btn btn-primary" disabled={mfaBusy}>
                    {mfaBusy ? <Spinner /> : null}
                    {mfaBusy ? "Activating…" : "Activate MFA"}
                  </button>
                  <button
                    type="button"
                    className="btn btn-ghost"
                    disabled={mfaBusy}
                    onClick={() => {
                      setMfaEnrollment(null);
                      setMfaCode("");
                      setMfaError(null);
                    }}
                  >
                    Cancel
                  </button>
                </div>
              </form>
            </div>
          ) : (
            <div className="mt-5 border-t border-paper-200 pt-5">
              <p className="text-sm leading-6 text-ink-600">
                MFA is not active for your account. A password alone protects your access to membership and audit data.
              </p>
              <button type="button" onClick={() => void startEnrollment()} className="btn btn-primary mt-4" disabled={mfaBusy}>
                {mfaBusy ? <Spinner /> : null}
                {mfaBusy ? "Preparing setup…" : "Set up authenticator MFA"}
              </button>
            </div>
          )}
        </section>

        <section className="card p-6" aria-labelledby="profile-heading">
          <p className="eyebrow">Identity</p>
          <h2 id="profile-heading" className="mt-2 font-serif text-2xl font-semibold text-ink">
            Your account
          </h2>
          <dl className="mt-5 divide-y divide-paper-200 text-sm">
            <div className="flex items-start justify-between gap-6 py-3">
              <dt className="text-ink-500">Name</dt>
              <dd className="text-right font-semibold text-ink">{me.user.full_name}</dd>
            </div>
            <div className="flex items-start justify-between gap-6 py-3">
              <dt className="text-ink-500">Email</dt>
              <dd className="break-all text-right font-mono text-xs text-ink">{me.user.email}</dd>
            </div>
            <div className="flex items-start justify-between gap-6 py-3">
              <dt className="text-ink-500">Workspace</dt>
              <dd className="text-right">
                <span className="block font-semibold text-ink">{me.tenant.name}</span>
                <span className="font-mono text-[11px] text-ink-500">{me.tenant.slug}</span>
              </dd>
            </div>
            <div className="flex items-start justify-between gap-6 py-3">
              <dt className="text-ink-500">Role</dt>
              <dd className="text-right">
                <Badge tone="teal">{ROLE_LABELS[me.role]}</Badge>
                <p className="mt-1 max-w-[250px] text-xs leading-5 text-ink-500">{ROLE_DESCRIPTIONS[me.role]}</p>
              </dd>
            </div>
            <div className="flex items-start justify-between gap-6 py-3">
              <dt className="text-ink-500">This session</dt>
              <dd className="text-right">
                <span className="block text-xs font-semibold text-ink">{amrLabel(me.session.amr)}</span>
                <span className="font-mono text-[11px] text-ink-500">Since {formatDateTime(me.session.created_at)}</span>
              </dd>
            </div>
          </dl>
          <div className="mt-5 rounded-md border border-paper-200 bg-paper-100/60 px-4 py-3 text-xs leading-5 text-ink-500">
            The platform has no impersonation or support backdoor. If you lose access, another owner, administrator or auditor must help through the audited workflows available to their role.
          </div>
        </section>
      </div>

      <section className="card overflow-hidden" aria-labelledby="sessions-heading">
        <div className="flex flex-wrap items-end justify-between gap-3 border-b border-paper-300 bg-paper-100/50 px-5 py-4">
          <div>
            <p className="eyebrow">Active access</p>
            <h2 id="sessions-heading" className="mt-1 font-serif text-xl font-semibold text-ink">
              Your sessions in this workspace
            </h2>
          </div>
          <button type="button" onClick={() => void loadSessions()} className="btn btn-secondary btn-sm" disabled={sessionsLoading}>
            {sessionsLoading ? <Spinner /> : null}
            Refresh
          </button>
        </div>

        <div className="space-y-3 p-4">
          {sessionsMessage ? <Notice tone="green">{sessionsMessage}</Notice> : null}
          {sessionsError ? <ErrorState error={sessionsError} onRetry={() => void loadSessions()} /> : null}
        </div>

        {sessionsLoading && sessions.length === 0 ? (
          <div className="p-5">
            <LoadingBlock label="Loading sessions" />
          </div>
        ) : null}
        {!sessionsLoading && !sessionsError && sessions.length === 0 ? (
          <div className="p-5">
            <EmptyState title="No sessions found" description="Sign in again to create a new session." />
          </div>
        ) : null}

        {sessions.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="data-table min-w-[820px]">
              <thead>
                <tr>
                  <th scope="col">Session</th>
                  <th scope="col">Client</th>
                  <th scope="col">Signed in</th>
                  <th scope="col">Last activity</th>
                  <th scope="col">Expires</th>
                  <th scope="col" className="text-right">Action</th>
                </tr>
              </thead>
              <tbody>
                {sessions.map((session) => {
                  const expired = new Date(session.expires_at).getTime() <= Date.now();
                  return (
                    <tr key={session.id}>
                      <td>
                        <p className="font-mono text-xs font-semibold text-ink">#{shortId(session.id)}</p>
                        <p className="mt-1 text-[11px] text-ink-500">
                          {amrLabel(session.amr)}
                          {session.revoked_at ? " · revoked" : expired ? " · expired" : ""}
                        </p>
                      </td>
                      <td className="max-w-[280px]">
                        <p className="break-words text-xs text-ink-700" title={session.user_agent ?? undefined}>
                          {session.user_agent ? shortId(session.user_agent, 58) : "Unknown client"}
                        </p>
                        <p className="mt-0.5 font-mono text-[11px] text-ink-500">{session.ip_address ?? "Unknown address"}</p>
                      </td>
                      <td className="whitespace-nowrap text-xs text-ink-600">{formatDateTime(session.created_at)}</td>
                      <td className="whitespace-nowrap text-xs text-ink-600">{formatDateTime(session.last_used_at)}</td>
                      <td className="whitespace-nowrap text-xs text-ink-600">{formatDateTime(session.expires_at)}</td>
                      <td className="text-right">
                        {session.current ? (
                          <Badge tone="teal">Current</Badge>
                        ) : session.revoked_at || expired ? (
                          <span className="text-xs text-ink-500">Inactive</span>
                        ) : (
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            disabled={revokingId === session.id}
                            onClick={() => void revokeSession(session)}
                          >
                            {revokingId === session.id ? <Spinner /> : null}
                            Revoke
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : null}
      </section>

      <section className="card overflow-hidden" aria-labelledby="keys-heading">
        <div className="flex flex-wrap items-end justify-between gap-3 border-b border-paper-300 bg-paper-100/50 px-5 py-4">
          <div>
            <p className="eyebrow">Encryption</p>
            <h2 id="keys-heading" className="mt-1 font-serif text-xl font-semibold text-ink">
              Workspace data-encryption keys
            </h2>
          </div>
          <div className="flex items-center gap-2">
            <Badge tone="teal">Per-tenant DEK</Badge>
            <button type="button" onClick={() => void loadKeys()} className="btn btn-secondary btn-sm" disabled={keysLoading}>
              {keysLoading ? <Spinner /> : null}
              Refresh
            </button>
          </div>
        </div>

        <div className="space-y-4 p-5">
          {keysMessage ? <Notice tone="green">{keysMessage}</Notice> : null}
          {keysError ? <ErrorState error={keysError} onRetry={() => void loadKeys()} /> : null}

          {keysLoading && keys.length === 0 ? <LoadingBlock label="Loading encryption keys" /> : null}
          {!keysLoading && !keysError && keys.length === 0 ? (
            <EmptyState title="No key metadata" description="The workspace has no recorded encryption key. Contact the platform operator." />
          ) : null}

          {activeKey ? (
            <div className="rounded-md border border-paper-200 bg-paper-100/60 p-4">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div>
                  <p className="text-sm font-semibold text-ink">
                    Active key: version {activeKey.version}
                  </p>
                  <p className="mt-1 font-mono text-[11px] text-ink-500">
                    {activeKey.algorithm} · KEK {activeKey.kek_id} · wrapped with AES-GCM and bound to this workspace
                  </p>
                </div>
                <Badge tone="green">Active</Badge>
              </div>
              <p className="mt-3 text-xs leading-5 text-ink-500">
                Every workspace receives an independent random data-encryption key. The master wrapping key is supplied by the deployment environment in Phase 1; a KMS/HSM backend replaces it behind the same interface.
              </p>
            </div>
          ) : null}

          {canRotate ? (
            <div className="rounded-md border border-paper-200 p-4">
              {confirmRotate ? (
                <div>
                  <p className="text-sm font-semibold text-ink">Rotate to a new active key version?</p>
                  <p className="mt-1 text-xs leading-5 text-ink-500">
                    The current key becomes retired but stays available for decryption. Phase 1 stores no evidence, so no payload re-encryption runs as part of this action.
                  </p>
                  <div className="mt-3 flex flex-wrap gap-2">
                    <button type="button" onClick={() => void rotateKey()} className="btn btn-primary btn-sm" disabled={rotating}>
                      {rotating ? <Spinner /> : null}
                      {rotating ? "Rotating…" : "Confirm rotation"}
                    </button>
                    <button type="button" onClick={() => setConfirmRotate(false)} className="btn btn-secondary btn-sm" disabled={rotating}>
                      Cancel
                    </button>
                  </div>
                </div>
              ) : (
                <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                  <div>
                    <p className="text-sm font-semibold text-ink">Rotate encryption key</p>
                    <p className="mt-1 text-xs leading-5 text-ink-500">Owner-only action. Creates a new wrapped key version and keeps retired versions for decryption.</p>
                  </div>
                  <button type="button" onClick={() => setConfirmRotate(true)} className="btn btn-secondary btn-sm shrink-0">
                    Rotate key
                  </button>
                </div>
              )}
            </div>
          ) : (
            <p className="text-xs leading-5 text-ink-500">Only the organisation owner can rotate workspace encryption keys. You can view key version metadata.</p>
          )}

          {keys.length > 0 ? (
            <div className="overflow-x-auto rounded-md border border-paper-200">
              <table className="data-table min-w-[620px]">
                <thead>
                  <tr>
                    <th scope="col">Version</th>
                    <th scope="col">Status</th>
                    <th scope="col">Algorithm</th>
                    <th scope="col">Created</th>
                    <th scope="col">Retired</th>
                  </tr>
                </thead>
                <tbody>
                  {keys.map((key) => (
                    <tr key={key.version}>
                      <td className="font-mono text-xs font-semibold text-ink">v{key.version}</td>
                      <td>{key.status === "active" ? <Badge tone="green">Active</Badge> : <Badge tone="neutral">Retired</Badge>}</td>
                      <td className="font-mono text-xs text-ink-600">{key.algorithm}</td>
                      <td className="whitespace-nowrap text-xs text-ink-600">{formatDateTime(key.created_at)}</td>
                      <td className="whitespace-nowrap text-xs text-ink-600">{formatDateTime(key.retired_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : null}
        </div>
      </section>
    </div>
  );
}
