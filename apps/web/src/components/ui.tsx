import type { ReactNode } from "react";

import { ApiError } from "@/lib/api";

type Tone = "neutral" | "teal" | "amber" | "red" | "green" | "ink";

const TONE_CLASSES: Record<Tone, string> = {
  neutral: "border-paper-300 bg-paper-100 text-ink-600",
  teal: "border-teal-100 bg-teal-50 text-teal-700",
  amber: "border-amber-100 bg-amber-50 text-amber-700",
  red: "border-signal-red/20 bg-signal-red/10 text-signal-red",
  green: "border-signal-green/20 bg-signal-green/10 text-signal-green",
  ink: "border-ink-700 bg-ink-800 text-paper-50",
};

export function Badge({ children, tone = "neutral" }: { children: ReactNode; tone?: Tone }) {
  return <span className={`pill ${TONE_CLASSES[tone]}`}>{children}</span>;
}

export function PageHeader({
  eyebrow,
  title,
  description,
  actions,
}: {
  eyebrow: string;
  title: string;
  description?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <header className="flex flex-col gap-4 border-b border-paper-300 pb-6 sm:flex-row sm:items-end sm:justify-between">
      <div className="max-w-3xl">
        <p className="eyebrow">{eyebrow}</p>
        <h1 className="mt-2 font-serif text-3xl font-semibold tracking-tight text-ink sm:text-4xl">{title}</h1>
        {description ? <p className="mt-2 max-w-2xl text-sm leading-6 text-ink-600">{description}</p> : null}
      </div>
      {actions ? <div className="flex shrink-0 flex-wrap gap-2">{actions}</div> : null}
    </header>
  );
}

export function Notice({
  tone = "neutral",
  title,
  children,
}: {
  tone?: Tone;
  title?: string;
  children: ReactNode;
}) {
  return (
    <div role={tone === "red" ? "alert" : "status"} className={`rounded-md border px-4 py-3 text-sm leading-6 ${TONE_CLASSES[tone]}`}>
      {title ? <p className="font-semibold">{title}</p> : null}
      <div className={title ? "mt-0.5" : undefined}>{children}</div>
    </div>
  );
}

export function Spinner() {
  return (
    <span
      aria-hidden="true"
      className="inline-block h-4 w-4 animate-spin rounded-full border-2 border-current border-r-transparent"
    />
  );
}

export function LoadingBlock({ label = "Loading workspace data" }: { label?: string }) {
  return (
    <div className="card flex min-h-[180px] flex-col items-center justify-center gap-3 p-8 text-sm text-ink-500" role="status">
      <Spinner />
      <span>{label}</span>
    </div>
  );
}

export function EmptyState({ title, description }: { title: string; description: string }) {
  return (
    <div className="card border-dashed p-8 text-center">
      <p className="font-serif text-xl font-semibold text-ink">{title}</p>
      <p className="mx-auto mt-2 max-w-md text-sm leading-6 text-ink-500">{description}</p>
    </div>
  );
}

export function errorMessage(error: unknown): string {
  if (error instanceof ApiError) return error.message;
  if (error instanceof Error) return error.message;
  return "Something went wrong.";
}

export function ErrorState({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  return (
    <div className="card border-signal-red/30 p-6" role="alert">
      <p className="eyebrow text-signal-red">Request could not be completed</p>
      <p className="mt-2 text-sm leading-6 text-ink-700">{errorMessage(error)}</p>
      {error instanceof ApiError && error.status === 403 ? (
        <p className="mt-2 text-xs text-ink-500">Your role does not grant this action. Ask an owner or administrator if you need access.</p>
      ) : null}
      {onRetry ? (
        <button type="button" onClick={onRetry} className="btn btn-secondary btn-sm mt-4">
          Try again
        </button>
      ) : null}
    </div>
  );
}

export function Metric({ label, value, hint }: { label: string; value: ReactNode; hint?: string }) {
  return (
    <div className="card p-5">
      <p className="text-[11px] font-semibold uppercase tracking-[0.14em] text-ink-500">{label}</p>
      <p className="mt-2 font-serif text-3xl font-semibold tracking-tight text-ink">{value}</p>
      {hint ? <p className="mt-1.5 text-xs leading-5 text-ink-500">{hint}</p> : null}
    </div>
  );
}
