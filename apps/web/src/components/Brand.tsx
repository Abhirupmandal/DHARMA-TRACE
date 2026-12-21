import Link from "next/link";

export function BrandMark({ className = "h-8 w-8" }: { className?: string }) {
  return (
    <svg viewBox="0 0 36 36" fill="none" aria-hidden="true" className={className}>
      <rect x="1" y="1" width="34" height="34" rx="9" fill="currentColor" opacity="0.08" />
      <path d="M9 25.5L15.5 11L21 21L27 8.5" stroke="currentColor" strokeWidth="2.1" strokeLinecap="round" strokeLinejoin="round" />
      <circle cx="9" cy="25.5" r="2.4" fill="currentColor" />
      <circle cx="15.5" cy="11" r="2.4" fill="currentColor" />
      <circle cx="21" cy="21" r="2.4" fill="currentColor" />
      <circle cx="27" cy="8.5" r="3" fill="currentColor" />
    </svg>
  );
}

export function BrandLockup({ dark = false }: { dark?: boolean }) {
  return (
    <Link href="/" className={`group inline-flex items-center gap-2.5 ${dark ? "text-paper-50" : "text-ink"}`}>
      <BrandMark className={`h-8 w-8 ${dark ? "text-teal-100" : "text-teal-700"}`} />
      <span className="leading-none">
        <span className="block font-serif text-[19px] font-semibold tracking-tight">DHARMA TRACE</span>
        <span
          className={`mt-1 block font-mono text-[9px] font-semibold uppercase tracking-[0.22em] ${
            dark ? "text-paper-300/70" : "text-ink-500"
          }`}
        >
          Cybercrime intelligence
        </span>
      </span>
    </Link>
  );
}
