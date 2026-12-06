"use client";

import { useMemo, useState } from "react";
import {
  ChevronDown,
  ChevronRight,
  FileWarning,
  Search,
  Terminal,
} from "lucide-react";
import type {
  DeltaChangeType,
  FindingDelta,
  NormalizedFinding,
  SecuritySnapshot,
  Severity,
  TemporalRiskDelta,
} from "@/lib/types";
import {
  CHANGE_TYPE_STYLES,
  formatSignedScore,
  SEVERITY_STYLES,
  truncateHash,
} from "@/lib/formatters";

interface DeltaDiffInspectorProps {
  delta: TemporalRiskDelta | null;
  baselineSnapshot: SecuritySnapshot | null;
  targetSnapshot: SecuritySnapshot | null;
}

const FILTER_TABS: Array<{ key: "ALL" | DeltaChangeType; label: string }> = [
  { key: "ALL", label: "All" },
  { key: "NEW", label: "New" },
  { key: "REGRESSED", label: "Regressed" },
  { key: "PERSISTING", label: "Persisting" },
  { key: "PERSISTING_RELOCATED", label: "Relocated" },
  { key: "DISAPPEARED_UNVERIFIED", label: "Disappeared (Unverified)" },
  { key: "SUPPRESSED", label: "Suppressed" },
];

export function DeltaDiffInspector({
  delta,
  baselineSnapshot,
  targetSnapshot,
}: DeltaDiffInspectorProps) {
  const [selectedState, setSelectedState] = useState<"ALL" | DeltaChangeType>(
    "ALL"
  );
  const [selectedSeverity, setSelectedSeverity] = useState<"all" | Severity>(
    "all"
  );
  const [searchQuery, setSearchQuery] = useState("");
  const [expandedKey, setExpandedKey] = useState<string | null>(null);

  const findingLookup = useMemo(() => {
    const byTargetFp = new Map<string, NormalizedFinding>();
    const byBaselineFp = new Map<string, NormalizedFinding>();
    for (const f of targetSnapshot?.findings ?? []) {
      byTargetFp.set(f.fingerprint, f);
    }
    for (const f of baselineSnapshot?.findings ?? []) {
      byBaselineFp.set(f.fingerprint, f);
    }
    return { byTargetFp, byBaselineFp };
  }, [baselineSnapshot, targetSnapshot]);

  const stateCounts = useMemo(() => {
    const counts: Record<string, number> = { ALL: 0 };
    for (const item of delta?.finding_deltas ?? []) {
      counts.ALL = (counts.ALL ?? 0) + 1;
      counts[item.change_type] = (counts[item.change_type] ?? 0) + 1;
    }
    return counts;
  }, [delta]);

  const filteredDeltas = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    return (delta?.finding_deltas ?? []).filter((item: FindingDelta) => {
      if (selectedState !== "ALL" && item.change_type !== selectedState) {
        return false;
      }
      const effectiveSeverity = item.severity_after ?? item.severity_before;
      if (selectedSeverity !== "all" && effectiveSeverity !== selectedSeverity) {
        return false;
      }
      if (query) {
        const matches =
          item.rule_id.toLowerCase().includes(query) ||
          item.title.toLowerCase().includes(query) ||
          item.asset_path.toLowerCase().includes(query) ||
          item.fingerprint.toLowerCase().includes(query);
        if (!matches) {
          return false;
        }
      }
      return true;
    });
  }, [delta, searchQuery, selectedSeverity, selectedState]);

  function resolveFindingContext(item: FindingDelta): NormalizedFinding | null {
    if (item.change_type === "DISAPPEARED_UNVERIFIED") {
      return findingLookup.byBaselineFp.get(item.fingerprint) ?? null;
    }
    return (
      findingLookup.byTargetFp.get(item.fingerprint) ??
      (item.matched_baseline_fingerprint
        ? findingLookup.byBaselineFp.get(item.matched_baseline_fingerprint) ??
          null
        : null)
    );
  }

  return (
    <section className="rounded-xl border border-slate-800/90 bg-panel/90 p-5 shadow-lg">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <FileWarning className="h-4 w-4 text-cyan-400" />
          <div>
            <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              Interactive Delta Diff Inspector
            </h2>
            <p className="text-xs text-slate-400">
              Inspect exact finding transitions, severity shifts, normalized
              paths, and redacted code snippets.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-500" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Filter rule, path, fingerprint…"
              className="w-56 rounded-md border border-slate-700 bg-obsidian py-1.5 pl-8 pr-2.5 text-xs text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <select
            aria-label="Filter by severity"
            value={selectedSeverity}
            onChange={(e) =>
              setSelectedSeverity(e.target.value as "all" | Severity)
            }
            className="rounded-md border border-slate-700 bg-obsidian px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
          >
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="info">Info</option>
          </select>
        </div>
      </div>

      {/* State Filter Pills */}
      <div className="mb-4 flex flex-wrap gap-1.5">
        {FILTER_TABS.map((tab) => {
          const count = stateCounts[tab.key] ?? 0;
          const active = selectedState === tab.key;
          return (
            <button
              key={tab.key}
              type="button"
              onClick={() => setSelectedState(tab.key)}
              className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-medium transition ${
                active
                  ? "border-cyan-400/70 bg-cyan-500/15 text-cyan-200"
                  : "border-slate-800 bg-obsidian/70 text-slate-400 hover:border-slate-700 hover:text-slate-200"
              }`}
            >
              <span>{tab.label}</span>
              <span className="rounded bg-slate-800 px-1.5 py-0.2 font-mono text-[10px] text-slate-300">
                {count}
              </span>
            </button>
          );
        })}
      </div>

      {!delta ? (
        <div className="flex h-36 items-center justify-center rounded-lg border border-dashed border-slate-800 bg-obsidian/50 text-xs text-slate-500">
          Ingest at least two snapshots to compute and inspect a temporal delta.
        </div>
      ) : filteredDeltas.length === 0 ? (
        <div className="flex h-32 items-center justify-center rounded-lg border border-dashed border-slate-800 bg-obsidian/50 text-xs text-slate-500">
          No finding transitions match the active filters.
        </div>
      ) : (
        <div className="divide-y divide-slate-800/80 overflow-hidden rounded-lg border border-slate-800 bg-obsidian/60">
          {filteredDeltas.map((item, idx) => {
            const rowKey = `${item.fingerprint}-${item.change_type}-${idx}`;
            const isExpanded = expandedKey === rowKey;
            const changeMeta = CHANGE_TYPE_STYLES[item.change_type];
            const displaySeverity = item.severity_after ?? item.severity_before;
            const context = resolveFindingContext(item);

            return (
              <div key={rowKey} className="transition hover:bg-slate-900/50">
                <button
                  type="button"
                  onClick={() =>
                    setExpandedKey(isExpanded ? null : rowKey)
                  }
                  className="flex w-full flex-wrap items-center justify-between gap-3 px-4 py-3 text-left"
                >
                  <div className="flex min-w-0 flex-1 items-start gap-3">
                    <span className="mt-0.5 text-slate-500">
                      {isExpanded ? (
                        <ChevronDown className="h-4 w-4" />
                      ) : (
                        <ChevronRight className="h-4 w-4" />
                      )}
                    </span>

                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          className={`rounded border px-2 py-0.5 font-mono text-[10px] font-semibold ${changeMeta.badgeClass}`}
                        >
                          {changeMeta.label}
                        </span>
                        {displaySeverity && (
                          <span
                            className={`rounded border px-1.5 py-0.5 font-mono text-[10px] uppercase ${SEVERITY_STYLES[displaySeverity]}`}
                          >
                            {displaySeverity}
                          </span>
                        )}
                        <span className="truncate text-sm font-medium text-slate-100">
                          {item.title}
                        </span>
                      </div>

                      <div className="flex flex-wrap items-center gap-3 font-mono text-xs text-slate-400">
                        <span className="text-cyan-300/90">
                          {item.asset_path}
                          {context?.location.start_line
                            ? `:${context.location.start_line}`
                            : ""}
                        </span>
                        <span>{item.rule_id}</span>
                        {item.change_type === "PERSISTING_RELOCATED" &&
                          item.relocated_from_line !== null &&
                          item.relocated_to_line !== null && (
                            <span className="text-cyan-300">
                              lines {item.relocated_from_line} →{" "}
                              {item.relocated_to_line}
                            </span>
                          )}
                        <span className="text-slate-500">
                          fp:{truncateHash(item.fingerprint, 12)}
                        </span>
                      </div>
                    </div>
                  </div>

                  <div className="flex items-center gap-3">
                    {item.severity_before &&
                      item.severity_after &&
                      item.severity_before !== item.severity_after && (
                        <span className="font-mono text-xs text-slate-400">
                          {item.severity_before} → {item.severity_after}
                        </span>
                      )}
                    <span
                      className={`min-w-[68px] text-right font-mono text-xs font-semibold ${
                        item.risk_contribution_delta > 0
                          ? "text-rose-400"
                          : item.risk_contribution_delta < 0
                            ? "text-emerald-400"
                            : "text-slate-400"
                      }`}
                    >
                      {formatSignedScore(item.risk_contribution_delta)}
                    </span>
                  </div>
                </button>

                {/* Expanded Safe Finding Details (no dangerouslySetInnerHTML) */}
                {isExpanded && (
                  <div className="border-t border-slate-800/70 bg-obsidian/90 px-11 py-3.5 text-xs">
                    <div className="grid gap-3 md:grid-cols-2">
                      <div className="space-y-1.5">
                        <p className="font-semibold text-slate-300">
                          Normalized Message
                        </p>
                        <p className="whitespace-pre-wrap text-slate-400">
                          {context?.message || item.notes || "No message body."}
                        </p>
                        {item.notes && context?.message && (
                          <p className="font-mono text-[11px] text-cyan-300/90">
                            Transition note: {item.notes}
                          </p>
                        )}
                      </div>

                      <div className="space-y-1.5 font-mono text-[11px] text-slate-400">
                        <div>
                          <span className="text-slate-500">Fingerprint: </span>
                          <span className="break-all text-slate-300">
                            {item.fingerprint}
                          </span>
                        </div>
                        {context?.location.symbol && (
                          <div>
                            <span className="text-slate-500">Symbol: </span>
                            <span className="text-slate-300">
                              {context.location.symbol}
                            </span>
                          </div>
                        )}
                        {context?.location.package_purl && (
                          <div>
                            <span className="text-slate-500">PURL: </span>
                            <span className="text-slate-300">
                              {context.location.package_purl}
                            </span>
                          </div>
                        )}
                        {context &&
                          (context.cwe_ids.length > 0 || context.cve_id) && (
                            <div className="flex flex-wrap gap-1.5 pt-1">
                              {context.cve_id && (
                                <span className="rounded border border-rose-500/40 bg-rose-500/10 px-1.5 py-0.5 text-rose-300">
                                  {context.cve_id}
                                </span>
                              )}
                              {context.cwe_ids.map((cwe) => (
                                <span
                                  key={cwe}
                                  className="rounded border border-slate-700 bg-slate-800 px-1.5 py-0.5 text-slate-300"
                                >
                                  {cwe}
                                </span>
                              ))}
                            </div>
                          )}
                      </div>
                    </div>

                    {context?.raw_snippet_redacted && (
                      <div className="mt-3">
                        <div className="mb-1 flex items-center gap-1.5 font-mono text-[11px] text-slate-400">
                          <Terminal className="h-3 w-3 text-emerald-400" />
                          <span>Redacted Code Snippet</span>
                        </div>
                        <pre className="overflow-x-auto rounded-md border border-slate-800 bg-slate-950 p-3 font-mono text-xs text-slate-200">
                          <code>{context.raw_snippet_redacted}</code>
                        </pre>
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}
