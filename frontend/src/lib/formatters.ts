import type { DeltaChangeType, Severity, VerificationStatus } from "./types";

export function formatShortTimestamp(isoString: string): string {
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) {
    return isoString;
  }
  return date.toLocaleString(undefined, {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function formatSignedScore(value: number): string {
  const rounded = value.toFixed(2);
  if (value > 0) {
    return `+${rounded}`;
  }
  return rounded;
}

export function truncateHash(value: string, length = 10): string {
  if (value.length <= length) {
    return value;
  }
  return `${value.slice(0, length)}…`;
}

export const SEVERITY_STYLES: Record<Severity, string> = {
  critical: "border-rose-500/40 bg-rose-500/15 text-rose-300",
  high: "border-orange-500/40 bg-orange-500/15 text-orange-300",
  medium: "border-amber-500/40 bg-amber-500/15 text-amber-300",
  low: "border-sky-500/40 bg-sky-500/15 text-sky-300",
  info: "border-slate-500/40 bg-slate-500/15 text-slate-300",
};

export const CHANGE_TYPE_STYLES: Record<
  DeltaChangeType,
  { label: string; badgeClass: string }
> = {
  NEW: {
    label: "NEW",
    badgeClass: "border-rose-500/50 bg-rose-500/20 text-rose-300",
  },
  REGRESSED: {
    label: "REGRESSED",
    badgeClass: "border-fuchsia-500/50 bg-fuchsia-500/20 text-fuchsia-300",
  },
  PERSISTING: {
    label: "PERSISTING",
    badgeClass: "border-amber-500/40 bg-amber-500/15 text-amber-300",
  },
  PERSISTING_RELOCATED: {
    label: "RELOCATED",
    badgeClass: "border-cyan-500/40 bg-cyan-500/15 text-cyan-300",
  },
  DISAPPEARED_UNVERIFIED: {
    label: "DISAPPEARED (UNVERIFIED)",
    badgeClass: "border-emerald-500/40 bg-emerald-500/15 text-emerald-300",
  },
  REMEDIATED_PROVEN: {
    label: "REMEDIATED (PROVEN)",
    badgeClass: "border-emerald-400/60 bg-emerald-500/25 text-emerald-200",
  },
  SUPPRESSED: {
    label: "SUPPRESSED",
    badgeClass: "border-slate-600/50 bg-slate-700/30 text-slate-400",
  },
};

export const VERIFICATION_STATUS_META: Record<
  VerificationStatus,
  { label: string; badgeClass: string }
> = {
  clean_no_change: {
    label: "Clean / No Drift",
    badgeClass: "border-slate-600/50 bg-slate-800/70 text-slate-300",
  },
  regression_detected: {
    label: "Regression Detected",
    badgeClass: "border-fuchsia-500/50 bg-fuchsia-500/15 text-fuchsia-300",
  },
  unverified_disappearance: {
    label: "Unverified Disappearance",
    badgeClass: "border-emerald-500/40 bg-emerald-500/15 text-emerald-300",
  },
  risk_increased: {
    label: "Risk Increased",
    badgeClass: "border-rose-500/50 bg-rose-500/15 text-rose-300",
  },
  mixed: {
    label: "Mixed Posture Shift",
    badgeClass: "border-amber-500/40 bg-amber-500/15 text-amber-300",
  },
};
