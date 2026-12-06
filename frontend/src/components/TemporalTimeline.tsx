"use client";

import { ArrowRight, GitCommitHorizontal, History } from "lucide-react";
import type { SecuritySnapshot, TemporalRiskDelta } from "@/lib/types";
import {
  formatShortTimestamp,
  formatSignedScore,
  truncateHash,
} from "@/lib/formatters";

interface TemporalTimelineProps {
  snapshots: SecuritySnapshot[];
  timelineDeltas: TemporalRiskDelta[];
  baselineId: string;
  targetId: string;
  onSelectPair: (baselineId: string, targetId: string) => void;
  comparing: boolean;
}

export function TemporalTimeline({
  snapshots,
  timelineDeltas,
  baselineId,
  targetId,
  onSelectPair,
  comparing,
}: TemporalTimelineProps) {
  const chartWidth = 860;
  const chartHeight = 200;
  const padX = 48;
  const padTop = 24;
  const padBottom = 34;
  const usableWidth = chartWidth - padX * 2;
  const usableHeight = chartHeight - padTop - padBottom;

  const maxRisk = Math.max(
    10,
    ...snapshots.map((s) => s.aggregate_risk_score)
  );
  const maxFindings = Math.max(1, ...snapshots.map((s) => s.findings_count));

  const points = snapshots.map((snap, idx) => {
    const x =
      snapshots.length === 1
        ? chartWidth / 2
        : padX + (idx / (snapshots.length - 1)) * usableWidth;
    const riskY =
      padTop +
      usableHeight -
      (snap.aggregate_risk_score / maxRisk) * usableHeight;
    const barHeight = (snap.findings_count / maxFindings) * (usableHeight * 0.45);
    return { snap, idx, x, riskY, barHeight };
  });

  const polylinePoints = points.map((p) => `${p.x},${p.riskY}`).join(" ");
  const areaPoints =
    points.length > 0
      ? `${points[0]!.x},${padTop + usableHeight} ${polylinePoints} ${points[points.length - 1]!.x},${padTop + usableHeight}`
      : "";

  return (
    <section className="rounded-xl border border-slate-800/90 bg-panel/90 p-5 shadow-lg">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-2.5">
          <History className="h-4 w-4 text-cyan-400" />
          <div>
            <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              Temporal Risk Timeline
            </h2>
            <p className="text-xs text-slate-400">
              Compare any historical baseline (t₀) against a target snapshot
              (t₁).
            </p>
          </div>
        </div>

        {/* Snapshot Comparison Selectors */}
        {snapshots.length >= 2 && (
          <div className="flex flex-wrap items-center gap-2 rounded-lg border border-slate-800 bg-obsidian px-3 py-2">
            <div className="flex items-center gap-1.5">
              <span className="font-mono text-[11px] font-semibold text-amber-300">
                t₀
              </span>
              <select
                aria-label="Baseline snapshot selector"
                value={baselineId}
                onChange={(e) => onSelectPair(e.target.value, targetId)}
                disabled={comparing}
                className="max-w-[210px] rounded border border-slate-700 bg-panel px-2 py-1 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
              >
                {snapshots.map((snap, idx) => (
                  <option key={snap.id} value={snap.id}>
                    #{idx + 1} • {formatShortTimestamp(snap.captured_at)} (
                    {snap.findings_count}f)
                  </option>
                ))}
              </select>
            </div>

            <ArrowRight className="h-3.5 w-3.5 text-slate-500" />

            <div className="flex items-center gap-1.5">
              <span className="font-mono text-[11px] font-semibold text-cyan-300">
                t₁
              </span>
              <select
                aria-label="Target snapshot selector"
                value={targetId}
                onChange={(e) => onSelectPair(baselineId, e.target.value)}
                disabled={comparing}
                className="max-w-[210px] rounded border border-slate-700 bg-panel px-2 py-1 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
              >
                {snapshots.map((snap, idx) => (
                  <option key={snap.id} value={snap.id}>
                    #{idx + 1} • {formatShortTimestamp(snap.captured_at)} (
                    {snap.findings_count}f)
                  </option>
                ))}
              </select>
            </div>
          </div>
        )}
      </div>

      {snapshots.length === 0 ? (
        <div className="flex h-40 items-center justify-center rounded-lg border border-dashed border-slate-800 bg-obsidian/50 text-xs text-slate-500">
          No snapshots ingested yet for this project scope.
        </div>
      ) : (
        <div className="space-y-4">
          {/* SVG Dual-Metric Trajectory Chart */}
          <div className="overflow-x-auto rounded-lg border border-slate-800/80 bg-obsidian/80 p-3">
            <svg
              viewBox={`0 0 ${chartWidth} ${chartHeight}`}
              className="h-48 w-full min-w-[540px]"
              role="img"
              aria-label="Temporal risk score and finding count trajectory"
            >
              <defs>
                <linearGradient id="riskAreaGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#06b6d4" stopOpacity="0.28" />
                  <stop offset="100%" stopColor="#06b6d4" stopOpacity="0.01" />
                </linearGradient>
              </defs>

              {/* Horizontal grid lines */}
              {[0, 0.25, 0.5, 0.75, 1].map((frac) => {
                const y = padTop + usableHeight * (1 - frac);
                const label = (maxRisk * frac).toFixed(0);
                return (
                  <g key={frac}>
                    <line
                      x1={padX}
                      y1={y}
                      x2={chartWidth - padX}
                      y2={y}
                      stroke="#1e293b"
                      strokeDasharray="4 4"
                    />
                    <text
                      x={padX - 8}
                      y={y + 4}
                      textAnchor="end"
                      className="fill-slate-500 font-mono text-[10px]"
                    >
                      {label}
                    </text>
                  </g>
                );
              })}

              {/* Finding count background bars */}
              {points.map(({ snap, x, barHeight }) => (
                <rect
                  key={`bar-${snap.id}`}
                  x={x - 10}
                  y={padTop + usableHeight - barHeight}
                  width={20}
                  height={Math.max(2, barHeight)}
                  rx={3}
                  className="fill-slate-700/50"
                />
              ))}

              {/* Risk trajectory fill & line */}
              {points.length > 1 && (
                <>
                  <polygon points={areaPoints} fill="url(#riskAreaGrad)" />
                  <polyline
                    fill="none"
                    stroke="#22d3ee"
                    strokeWidth={2.5}
                    points={polylinePoints}
                  />
                </>
              )}

              {/* Clickable snapshot nodes */}
              {points.map(({ snap, idx, x, riskY }) => {
                const isBaseline = snap.id === baselineId;
                const isTarget = snap.id === targetId;
                const fill = isTarget
                  ? "#22d3ee"
                  : isBaseline
                    ? "#fbbf24"
                    : "#94a3b8";

                return (
                  <g
                    key={snap.id}
                    className="cursor-pointer"
                    onClick={() => {
                      if (snapshots.length >= 2 && snap.id !== baselineId) {
                        onSelectPair(baselineId, snap.id);
                      }
                    }}
                  >
                    <circle
                      cx={x}
                      cy={riskY}
                      r={isTarget || isBaseline ? 7 : 5}
                      fill={fill}
                      stroke="#070b14"
                      strokeWidth={2}
                    />
                    <text
                      x={x}
                      y={riskY - 11}
                      textAnchor="middle"
                      className="fill-slate-200 font-mono text-[10px] font-semibold"
                    >
                      {snap.aggregate_risk_score.toFixed(1)}
                    </text>
                    <text
                      x={x}
                      y={chartHeight - 10}
                      textAnchor="middle"
                      className={`font-mono text-[10px] ${
                        isTarget
                          ? "fill-cyan-300 font-semibold"
                          : isBaseline
                            ? "fill-amber-300 font-semibold"
                            : "fill-slate-400"
                      }`}
                    >
                      #{idx + 1}
                      {snap.source_commit_sha
                        ? ` (${truncateHash(snap.source_commit_sha, 6)})`
                        : ""}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>

          {/* Sequential Transition Strip */}
          {timelineDeltas.length > 0 && (
            <div>
              <div className="mb-2 flex items-center justify-between text-xs text-slate-400">
                <span>Sequential Snapshot Transitions</span>
                <span className="font-mono text-[11px] text-slate-500">
                  Legend: amber = t₀ baseline, cyan = t₁ target, bars = finding
                  volume
                </span>
              </div>
              <div className="flex flex-wrap gap-2">
                {timelineDeltas.map((step, idx) => {
                  const active =
                    step.baseline_snapshot_id === baselineId &&
                    step.target_snapshot_id === targetId;
                  const targetSnap = snapshots.find(
                    (s) => s.id === step.target_snapshot_id
                  );

                  return (
                    <button
                      key={step.id}
                      type="button"
                      onClick={() =>
                        onSelectPair(
                          step.baseline_snapshot_id,
                          step.target_snapshot_id
                        )
                      }
                      className={`flex items-center gap-2.5 rounded-lg border px-3 py-2 text-left text-xs transition ${
                        active
                          ? "border-cyan-400/70 bg-cyan-500/10 text-slate-100"
                          : "border-slate-800 bg-obsidian/80 text-slate-300 hover:border-slate-700"
                      }`}
                    >
                      <span className="font-mono text-[11px] text-slate-400">
                        #{idx + 1} → #{idx + 2}
                      </span>
                      <span
                        className={`font-mono font-semibold ${
                          step.net_risk_delta > 0
                            ? "text-rose-400"
                            : step.net_risk_delta < 0
                              ? "text-emerald-400"
                              : "text-slate-300"
                        }`}
                      >
                        {formatSignedScore(step.net_risk_delta)}
                      </span>
                      {targetSnap?.source_commit_sha && (
                        <span className="inline-flex items-center gap-1 font-mono text-[11px] text-slate-400">
                          <GitCommitHorizontal className="h-3 w-3" />
                          {truncateHash(targetSnap.source_commit_sha, 7)}
                        </span>
                      )}
                      {step.counts.regressed > 0 && (
                        <span className="rounded bg-fuchsia-500/20 px-1.5 py-0.5 font-mono text-[10px] text-fuchsia-300">
                          {step.counts.regressed} regressed
                        </span>
                      )}
                    </button>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
