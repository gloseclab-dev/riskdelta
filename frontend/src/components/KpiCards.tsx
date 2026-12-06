"use client";

import {
  AlertTriangle,
  ArrowDownRight,
  ArrowUpRight,
  Clock,
  EyeOff,
  Layers,
  RotateCcw,
} from "lucide-react";
import type { SecuritySnapshot, TemporalRiskDelta } from "@/lib/types";
import {
  formatSignedScore,
  VERIFICATION_STATUS_META,
} from "@/lib/formatters";

interface KpiCardsProps {
  delta: TemporalRiskDelta | null;
  targetSnapshot: SecuritySnapshot | null;
}

export function KpiCards({ delta, targetSnapshot }: KpiCardsProps) {
  const totalFindings = targetSnapshot?.findings_count ?? 0;
  const counts = delta?.counts;
  const netDelta = delta?.net_risk_delta ?? 0;
  const statusMeta = delta
    ? VERIFICATION_STATUS_META[delta.verification_status]
    : null;

  const persistingTotal = counts
    ? counts.persisting + counts.persisting_relocated
    : 0;

  return (
    <section aria-label="Executive Risk KPIs" className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
      {/* Total Findings */}
      <div className="rounded-xl border border-slate-800/90 bg-panel/90 p-4 shadow">
        <div className="flex items-center justify-between text-xs font-medium uppercase tracking-wider text-slate-400">
          <span>Total Findings</span>
          <Layers className="h-4 w-4 text-cyan-400" />
        </div>
        <div className="mt-2 flex items-baseline gap-2">
          <span className="font-mono text-2xl font-bold text-slate-100">
            {totalFindings}
          </span>
          {targetSnapshot && (
            <span className="font-mono text-xs text-slate-400">
              risk {targetSnapshot.aggregate_risk_score.toFixed(2)}
            </span>
          )}
        </div>
        <p className="mt-1.5 text-[11px] text-slate-500">
          {targetSnapshot
            ? `Target snapshot (${targetSnapshot.tool_manifests.map((m) => m.name).join(", ") || "scan"})`
            : "Ingest a snapshot to begin"}
        </p>
      </div>

      {/* Net Risk Delta */}
      <div className="rounded-xl border border-slate-800/90 bg-panel/90 p-4 shadow">
        <div className="flex items-center justify-between text-xs font-medium uppercase tracking-wider text-slate-400">
          <span>Net Risk Delta</span>
          {netDelta > 0 ? (
            <ArrowUpRight className="h-4 w-4 text-rose-400" />
          ) : (
            <ArrowDownRight className="h-4 w-4 text-emerald-400" />
          )}
        </div>
        <div className="mt-2 flex items-baseline gap-2">
          <span
            className={`font-mono text-2xl font-bold ${
              !delta
                ? "text-slate-400"
                : netDelta > 0
                  ? "text-rose-400"
                  : netDelta < 0
                    ? "text-emerald-400"
                    : "text-slate-200"
            }`}
          >
            {delta ? formatSignedScore(netDelta) : "—"}
          </span>
          {delta && (
            <span className="font-mono text-[11px] text-slate-400">
              {delta.baseline_risk_score.toFixed(1)} →{" "}
              {delta.target_risk_score.toFixed(1)}
            </span>
          )}
        </div>
        <div className="mt-1.5">
          {statusMeta ? (
            <span
              className={`inline-block rounded border px-1.5 py-0.5 text-[10px] font-semibold ${statusMeta.badgeClass}`}
            >
              {statusMeta.label}
            </span>
          ) : (
            <span className="text-[11px] text-slate-500">
              Requires 2 snapshots
            </span>
          )}
        </div>
      </div>

      {/* New */}
      <div className="rounded-xl border border-rose-500/20 bg-panel/90 p-4 shadow">
        <div className="flex items-center justify-between text-xs font-medium uppercase tracking-wider text-slate-400">
          <span>New</span>
          <AlertTriangle className="h-4 w-4 text-rose-400" />
        </div>
        <div className="mt-2 flex items-baseline gap-2">
          <span className="font-mono text-2xl font-bold text-rose-300">
            {counts ? counts.new : "—"}
          </span>
          <span className="rounded border border-rose-500/30 bg-rose-500/10 px-1.5 py-0.5 font-mono text-[10px] text-rose-300">
            NEW
          </span>
        </div>
        <p className="mt-1.5 text-[11px] text-slate-500">
          Introduced in target vs baseline
        </p>
      </div>

      {/* Regressed */}
      <div className="rounded-xl border border-fuchsia-500/20 bg-panel/90 p-4 shadow">
        <div className="flex items-center justify-between text-xs font-medium uppercase tracking-wider text-slate-400">
          <span>Regressed</span>
          <RotateCcw className="h-4 w-4 text-fuchsia-400" />
        </div>
        <div className="mt-2 flex items-baseline gap-2">
          <span className="font-mono text-2xl font-bold text-fuchsia-300">
            {counts ? counts.regressed : "—"}
          </span>
          <span className="rounded border border-fuchsia-500/30 bg-fuchsia-500/10 px-1.5 py-0.5 font-mono text-[10px] text-fuchsia-300">
            REGRESSED
          </span>
        </div>
        <p className="mt-1.5 text-[11px] text-slate-500">
          Previously disappeared, reappeared
        </p>
      </div>

      {/* Persisting */}
      <div className="rounded-xl border border-amber-500/20 bg-panel/90 p-4 shadow">
        <div className="flex items-center justify-between text-xs font-medium uppercase tracking-wider text-slate-400">
          <span>Persisting</span>
          <Clock className="h-4 w-4 text-amber-400" />
        </div>
        <div className="mt-2 flex items-baseline gap-2">
          <span className="font-mono text-2xl font-bold text-amber-300">
            {counts ? persistingTotal : "—"}
          </span>
          {counts && counts.persisting_relocated > 0 && (
            <span className="rounded border border-cyan-500/30 bg-cyan-500/10 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300">
              {counts.persisting_relocated} relocated
            </span>
          )}
        </div>
        <p className="mt-1.5 text-[11px] text-slate-500">
          Unresolved debt carried forward
        </p>
      </div>

      {/* Disappeared (Unverified) */}
      <div className="rounded-xl border border-emerald-500/20 bg-panel/90 p-4 shadow">
        <div className="flex items-center justify-between text-xs font-medium uppercase tracking-wider text-slate-400">
          <span>Disappeared</span>
          <EyeOff className="h-4 w-4 text-emerald-400" />
        </div>
        <div className="mt-2 flex items-baseline gap-2">
          <span className="font-mono text-2xl font-bold text-emerald-300">
            {counts ? counts.disappeared_unverified : "—"}
          </span>
          <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] text-emerald-300">
            UNVERIFIED
          </span>
        </div>
        <p className="mt-1.5 text-[11px] text-slate-500">
          Absent in target without proof link
        </p>
      </div>
    </section>
  );
}
