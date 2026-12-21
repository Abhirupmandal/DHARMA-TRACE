"use client";

import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";

import { useSession } from "@/components/SessionProvider";
import {
  Badge,
  EmptyState,
  ErrorState,
  LoadingBlock,
  Notice,
  PageHeader,
  Spinner,
  errorMessage,
} from "@/components/ui";
import { apiFetch } from "@/lib/api";
import { ASSIGNABLE_ROLES, ROLE_LABELS, formatDateTime } from "@/lib/format";
import type { InvitationCreated, Member, MembershipStatus, Role } from "@/lib/types";

function roleTone(role: Role): "teal" | "ink" | "neutral" {
  if (role === "owner") return "ink";
  if (role === "admin") return "teal";
  return "neutral";
}

export default function MembersPage() {
  const { me } = useSession();
  const [members, setMembers] = useState<Member[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);

  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteRole, setInviteRole] = useState<Role>("analyst");
  const [inviting, setInviting] = useState(false);
  const [inviteError, setInviteError] = useState<unknown>(null);
  const [inviteLink, setInviteLink] = useState<string | null>(null);
  const [inviteRecipient, setInviteRecipient] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const [busyUserId, setBusyUserId] = useState<string | null>(null);
  const [actionError, setActionError] = useState<unknown>(null);
  const [actionMessage, setActionMessage] = useState<string | null>(null);
  const [confirmSuspendId, setConfirmSuspendId] = useState<string | null>(null);

  const canInvite = me?.permissions.includes("member.invite") ?? false;
  const canUpdate = me?.permissions.includes("member.update") ?? false;

  const loadMembers = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setMembers(await apiFetch<Member[]>("/members"));
    } catch (caught) {
      setError(caught);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadMembers();
  }, [loadMembers]);

  const activeCount = useMemo(() => members.filter((member) => member.status === "active").length, [members]);

  if (!me) return null;

  async function handleInvite(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setInviteError(null);
    setActionError(null);
    setActionMessage(null);
    setInviteLink(null);
    setCopied(false);
    setInviting(true);
    try {
      const created = await apiFetch<InvitationCreated>("/members/invitations", {
        method: "POST",
        body: { email: inviteEmail.trim(), role: inviteRole },
      });
      const link = `${window.location.origin}/accept-invitation?token=${encodeURIComponent(created.invite_token)}`;
      setInviteLink(link);
      setInviteRecipient(created.email);
      setInviteEmail("");
    } catch (caught) {
      setInviteError(caught);
    } finally {
      setInviting(false);
    }
  }

  async function copyInviteLink() {
    if (!inviteLink) return;
    try {
      await navigator.clipboard.writeText(inviteLink);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2500);
    } catch {
      setCopied(false);
    }
  }

  async function changeRole(member: Member, role: Role) {
    if (role === member.role) return;
    setBusyUserId(member.user_id);
    setActionError(null);
    setActionMessage(null);
    try {
      const updated = await apiFetch<Member>(`/members/${member.user_id}`, {
        method: "PATCH",
        body: { role },
      });
      setMembers((current) => current.map((item) => (item.user_id === updated.user_id ? updated : item)));
      setActionMessage(`${updated.full_name} is now ${ROLE_LABELS[updated.role]}. The change applies to their next request.`);
    } catch (caught) {
      setActionError(caught);
    } finally {
      setBusyUserId(null);
    }
  }

  async function changeStatus(member: Member, status: MembershipStatus) {
    setBusyUserId(member.user_id);
    setActionError(null);
    setActionMessage(null);
    setConfirmSuspendId(null);
    try {
      const updated = await apiFetch<Member>(`/members/${member.user_id}`, {
        method: "PATCH",
        body: { status },
      });
      setMembers((current) => current.map((item) => (item.user_id === updated.user_id ? updated : item)));
      setActionMessage(
        status === "suspended"
          ? `${updated.full_name} was suspended and all of their sessions in this workspace were revoked.`
          : `${updated.full_name} was reactivated. They can sign in again.`,
      );
    } catch (caught) {
      setActionError(caught);
    } finally {
      setBusyUserId(null);
    }
  }

  return (
    <div className="space-y-7">
      <PageHeader
        eyebrow="Access control"
        title="Members"
        description="People with a membership in this workspace, their roles and their account status. Role and status changes are enforced by the API and recorded in the audit chain."
        actions={
          <>
            <Badge tone="green">{activeCount} active</Badge>
            <Badge tone="neutral">{members.length} total</Badge>
          </>
        }
      />

      {canInvite ? (
        <section className="card p-6" aria-labelledby="invite-heading">
          <div className="max-w-2xl">
            <p className="eyebrow">Invite a colleague</p>
            <h2 id="invite-heading" className="mt-2 font-serif text-2xl font-semibold text-ink">
              Add someone to this workspace
            </h2>
            <p className="mt-2 text-sm leading-6 text-ink-600">
              Invitations are single-use and expire after 72 hours. The invitation gives access only to this workspace. Owners cannot be created by invitation in Phase 1.
            </p>
          </div>

          <form onSubmit={handleInvite} className="mt-5 grid gap-4 md:grid-cols-[minmax(0,1fr)_200px_auto] md:items-end" noValidate>
            <div>
              <label htmlFor="invite-email" className="label">
                Email address
              </label>
              <input
                id="invite-email"
                type="email"
                value={inviteEmail}
                onChange={(event) => setInviteEmail(event.target.value)}
                className="input"
                placeholder="colleague@institution.org"
                autoComplete="off"
                required
                disabled={inviting}
              />
            </div>
            <div>
              <label htmlFor="invite-role" className="label">
                Role
              </label>
              <select
                id="invite-role"
                value={inviteRole}
                onChange={(event) => setInviteRole(event.target.value as Role)}
                className="input"
                disabled={inviting}
              >
                {ASSIGNABLE_ROLES.map((role) => (
                  <option key={role} value={role}>
                    {ROLE_LABELS[role]}
                  </option>
                ))}
              </select>
            </div>
            <button type="submit" className="btn btn-primary md:mb-[1px]" disabled={inviting}>
              {inviting ? <Spinner /> : null}
              {inviting ? "Creating…" : "Create invitation"}
            </button>
          </form>

          <div className="mt-4 space-y-3">
            {inviteError ? <Notice tone="red">{errorMessage(inviteError)}</Notice> : null}
            {inviteLink ? (
              <div className="rounded-md border border-teal-100 bg-teal-50 p-4" role="status">
                <div className="flex flex-col gap-1 sm:flex-row sm:items-start sm:justify-between">
                  <div>
                    <p className="text-sm font-semibold text-teal-800">Invitation created for {inviteRecipient}</p>
                    <p className="mt-1 text-xs leading-5 text-teal-700">
                      Email delivery is not connected in this build. Copy this one-time link and send it over a trusted channel. It will not be shown again.
                    </p>
                  </div>
                  <button type="button" onClick={() => void copyInviteLink()} className="btn btn-secondary btn-sm mt-2 shrink-0 sm:mt-0">
                    {copied ? "Copied" : "Copy link"}
                  </button>
                </div>
                <label htmlFor="invite-link" className="sr-only">
                  One-time invitation link
                </label>
                <input
                  id="invite-link"
                  readOnly
                  value={inviteLink}
                  onFocus={(event) => event.target.select()}
                  className="input mt-3 font-mono text-xs"
                />
              </div>
            ) : null}
          </div>
        </section>
      ) : (
        <Notice tone="neutral" title="Read-only member directory">
          Your role can view members but cannot invite or change them. An owner or administrator can make access changes.
        </Notice>
      )}

      <section aria-labelledby="directory-heading" className="space-y-3">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div>
            <p className="eyebrow">Directory</p>
            <h2 id="directory-heading" className="mt-1 font-serif text-2xl font-semibold text-ink">
              Workspace membership
            </h2>
          </div>
          <button type="button" onClick={() => void loadMembers()} className="btn btn-secondary btn-sm" disabled={loading}>
            {loading ? <Spinner /> : null}
            Refresh
          </button>
        </div>

        {actionError ? <Notice tone="red">{errorMessage(actionError)}</Notice> : null}
        {actionMessage ? <Notice tone="green">{actionMessage}</Notice> : null}

        {loading && members.length === 0 ? <LoadingBlock label="Loading members" /> : null}
        {error && members.length === 0 ? <ErrorState error={error} onRetry={() => void loadMembers()} /> : null}
        {!loading && !error && members.length === 0 ? (
          <EmptyState title="No members yet" description="Invite the first colleague to give them access to this workspace." />
        ) : null}

        {members.length > 0 ? (
          <div className="card overflow-hidden">
            <div className="overflow-x-auto">
              <table className="data-table min-w-[840px]">
                <thead>
                  <tr>
                    <th scope="col">Member</th>
                    <th scope="col">Role</th>
                    <th scope="col">Status</th>
                    <th scope="col">MFA</th>
                    <th scope="col">Joined</th>
                    <th scope="col" className="text-right">
                      Access actions
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {members.map((member) => {
                    const isSelf = member.user_id === me.user.id;
                    const isOwner = member.role === "owner";
                    const protectedRow = isSelf || isOwner;
                    const busy = busyUserId === member.user_id;
                    return (
                      <tr key={member.user_id}>
                        <td>
                          <p className="font-semibold text-ink">
                            {member.full_name}
                            {isSelf ? <span className="ml-2 text-[11px] font-medium text-ink-500">(you)</span> : null}
                          </p>
                          <p className="mt-0.5 text-xs text-ink-500">{member.email}</p>
                        </td>
                        <td>
                          {isOwner || !canUpdate || isSelf || busy ? (
                            <Badge tone={roleTone(member.role)}>{ROLE_LABELS[member.role]}</Badge>
                          ) : (
                            <label className="sr-only" htmlFor={`role-${member.user_id}`}>
                              Role for {member.full_name}
                            </label>
                          )}
                          {!isOwner && canUpdate && !isSelf && !busy ? (
                            <select
                              id={`role-${member.user_id}`}
                              value={member.role}
                              onChange={(event) => void changeRole(member, event.target.value as Role)}
                              className="input min-w-[160px] py-1.5 text-xs"
                            >
                              {ASSIGNABLE_ROLES.map((role) => (
                                <option key={role} value={role}>
                                  {ROLE_LABELS[role]}
                                </option>
                              ))}
                            </select>
                          ) : null}
                          {isOwner ? <p className="mt-1 text-[11px] text-ink-500">Protected in Phase 1</p> : null}
                        </td>
                        <td>
                          {member.status === "active" ? (
                            <Badge tone="green">Active</Badge>
                          ) : (
                            <Badge tone="red">Suspended</Badge>
                          )}
                        </td>
                        <td>
                          {member.mfa_enabled ? <Badge tone="teal">TOTP on</Badge> : <span className="text-xs text-ink-500">Not enabled</span>}
                        </td>
                        <td className="whitespace-nowrap text-xs text-ink-500">{formatDateTime(member.created_at)}</td>
                        <td>
                          <div className="flex justify-end">
                            {protectedRow ? (
                              <span className="text-xs text-ink-500">{isOwner ? "Owner locked" : "Manage in Security"}</span>
                            ) : !canUpdate ? (
                              <span className="text-xs text-ink-500">Read only</span>
                            ) : confirmSuspendId === member.user_id ? (
                              <div className="flex flex-wrap items-center justify-end gap-2">
                                <span className="text-xs font-medium text-signal-red">Suspend and revoke sessions?</span>
                                <button
                                  type="button"
                                  className="btn btn-danger btn-sm"
                                  disabled={busy}
                                  onClick={() => void changeStatus(member, "suspended")}
                                >
                                  {busy ? <Spinner /> : null}
                                  Confirm
                                </button>
                                <button
                                  type="button"
                                  className="btn btn-secondary btn-sm"
                                  disabled={busy}
                                  onClick={() => setConfirmSuspendId(null)}
                                >
                                  Cancel
                                </button>
                              </div>
                            ) : member.status === "active" ? (
                              <button
                                type="button"
                                className="btn btn-secondary btn-sm"
                                disabled={busy}
                                onClick={() => setConfirmSuspendId(member.user_id)}
                              >
                                Suspend
                              </button>
                            ) : (
                              <button
                                type="button"
                                className="btn btn-secondary btn-sm"
                                disabled={busy}
                                onClick={() => void changeStatus(member, "active")}
                              >
                                {busy ? <Spinner /> : null}
                                Reactivate
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-paper-200 bg-paper-100/60 px-4 py-2.5 text-[11px] text-ink-500">
              <span>Changes apply immediately on the server. Existing access tokens are re-checked against current membership on every request.</span>
              <span className="font-mono uppercase tracking-[0.1em]">RBAC enforced by API</span>
            </div>
          </div>
        ) : null}
      </section>
    </div>
  );
}
