"use client";

import { useRef, useState, type ChangeEvent, type DragEvent } from "react";
import {
  CheckCircle2,
  FileCode2,
  GitBranch,
  GitCommitHorizontal,
  UploadCloud,
} from "lucide-react";
import type { ReportFormat, SecuritySnapshot } from "@/lib/types";
import { truncateHash } from "@/lib/formatters";

interface IngestionPanelProps {
  projectId: string;
  projectName?: string;
  onUpload: (input: {
    projectId: string;
    file: File;
    reportFormat?: ReportFormat | "";
    sourceCommitSha?: string;
    branch?: string;
  }) => Promise<SecuritySnapshot>;
}

export function IngestionPanel({
  projectId,
  projectName,
  onUpload,
}: IngestionPanelProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [branch, setBranch] = useState("main");
  const [commitSha, setCommitSha] = useState("");
  const [reportFormat, setReportFormat] = useState<ReportFormat | "">("");
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [lastIngested, setLastIngested] = useState<SecuritySnapshot | null>(
    null
  );

  function handleFilePicked(file: File | undefined) {
    if (!file) {
      return;
    }
    setSelectedFile(file);
    setError(null);
  }

  function handleDragOver(event: DragEvent<HTMLDivElement>) {
    event.preventDefault();
    event.stopPropagation();
    setDragActive(true);
  }

  function handleDragLeave(event: DragEvent<HTMLDivElement>) {
    event.preventDefault();
    event.stopPropagation();
    setDragActive(false);
  }

  function handleDrop(event: DragEvent<HTMLDivElement>) {
    event.preventDefault();
    event.stopPropagation();
    setDragActive(false);
    const file = event.dataTransfer.files[0];
    handleFilePicked(file);
  }

  function handleFileInputChange(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    handleFilePicked(file);
  }

  async function handleIngestSubmit() {
    if (!projectId) {
      setError("Select or create a project scope before uploading a report.");
      return;
    }
    if (!selectedFile) {
      setError("Select or drop a SARIF 2.1.0 or JSON report file first.");
      return;
    }

    setUploading(true);
    setError(null);
    try {
      const snapshot = await onUpload({
        projectId,
        file: selectedFile,
        reportFormat,
        sourceCommitSha: commitSha,
        branch,
      });
      setLastIngested(snapshot);
      setSelectedFile(null);
      if (fileInputRef.current) {
        fileInputRef.current.value = "";
      }
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Failed to ingest security report."
      );
    } finally {
      setUploading(false);
    }
  }

  return (
    <section className="rounded-xl border border-slate-800/90 bg-panel/90 p-5 shadow-lg">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
            Local Report Ingestion
          </h2>
          <p className="text-xs text-slate-400">
            Ingest offline SARIF 2.1.0 or RISKDELTA JSON reports into immutable
            snapshots
            {projectName ? ` for ${projectName}` : ""}.
          </p>
        </div>
        <span className="rounded border border-slate-700/80 bg-obsidian px-2 py-1 font-mono text-[11px] text-slate-400">
          POST /api/v1/snapshots/upload
        </span>
      </div>

      <div className="grid gap-4 lg:grid-cols-12">
        {/* Dropzone */}
        <div className="lg:col-span-6">
          <div
            role="button"
            tabIndex={0}
            onClick={() => fileInputRef.current?.click()}
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === " ") {
                e.preventDefault();
                fileInputRef.current?.click();
              }
            }}
            onDragOver={handleDragOver}
            onDragLeave={handleDragLeave}
            onDrop={handleDrop}
            className={`flex h-full min-h-[126px] cursor-pointer flex-col items-center justify-center rounded-lg border-2 border-dashed px-4 py-4 text-center transition ${
              dragActive
                ? "border-cyan-400 bg-cyan-500/10"
                : "border-slate-700 bg-obsidian/70 hover:border-slate-500 hover:bg-obsidian"
            }`}
          >
            <input
              ref={fileInputRef}
              type="file"
              accept=".sarif,.json,.sarif.json,application/json"
              onChange={handleFileInputChange}
              className="hidden"
            />
            {selectedFile ? (
              <div className="flex flex-col items-center gap-1.5">
                <FileCode2 className="h-7 w-7 text-cyan-300" />
                <p className="font-mono text-sm font-medium text-slate-100">
                  {selectedFile.name}
                </p>
                <p className="text-xs text-slate-400">
                  {(selectedFile.size / 1024).toFixed(1)} KiB • Click or drop to
                  replace
                </p>
              </div>
            ) : (
              <div className="flex flex-col items-center gap-1.5">
                <UploadCloud className="h-7 w-7 text-slate-400" />
                <p className="text-sm font-medium text-slate-200">
                  Drop SARIF / JSON report here or click to browse
                </p>
                <p className="text-xs text-slate-500">
                  Zero cloud credentials • Secrets automatically redacted on
                  ingest
                </p>
              </div>
            )}
          </div>
        </div>

        {/* Metadata + Submit */}
        <div className="flex flex-col justify-between gap-3 lg:col-span-6">
          <div className="grid gap-3 sm:grid-cols-3">
            <div>
              <label
                htmlFor="ingest-branch"
                className="mb-1 flex items-center gap-1 text-xs font-medium text-slate-400"
              >
                <GitBranch className="h-3 w-3" />
                Branch
              </label>
              <input
                id="ingest-branch"
                type="text"
                value={branch}
                onChange={(e) => setBranch(e.target.value)}
                placeholder="main"
                className="w-full rounded-md border border-slate-700 bg-obsidian px-2.5 py-1.5 font-mono text-xs text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <div>
              <label
                htmlFor="ingest-commit"
                className="mb-1 flex items-center gap-1 text-xs font-medium text-slate-400"
              >
                <GitCommitHorizontal className="h-3 w-3" />
                Commit SHA
              </label>
              <input
                id="ingest-commit"
                type="text"
                value={commitSha}
                onChange={(e) => setCommitSha(e.target.value)}
                placeholder="optional (e.g. a1b2c3d)"
                className="w-full rounded-md border border-slate-700 bg-obsidian px-2.5 py-1.5 font-mono text-xs text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <div>
              <label
                htmlFor="ingest-format"
                className="mb-1 block text-xs font-medium text-slate-400"
              >
                Report Format
              </label>
              <select
                id="ingest-format"
                value={reportFormat}
                onChange={(e) =>
                  setReportFormat(e.target.value as ReportFormat | "")
                }
                className="w-full rounded-md border border-slate-700 bg-obsidian px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
              >
                <option value="">Auto-detect</option>
                <option value="sarif">SARIF 2.1.0</option>
                <option value="json">RISKDELTA JSON</option>
              </select>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="text-xs text-slate-400">
              {error ? (
                <span className="text-rose-400">{error}</span>
              ) : lastIngested ? (
                <span className="inline-flex items-center gap-1.5 text-emerald-300">
                  <CheckCircle2 className="h-3.5 w-3.5" />
                  Ingested snapshot{" "}
                  <code className="font-mono">
                    {truncateHash(lastIngested.id, 8)}
                  </code>{" "}
                  ({lastIngested.findings_count} findings, risk{" "}
                  {lastIngested.aggregate_risk_score.toFixed(2)})
                </span>
              ) : (
                <span>
                  Supports Semgrep, Trivy, CodeQL SARIF 2.1.0, or native JSON
                  1.0.
                </span>
              )}
            </div>

            <button
              type="button"
              onClick={handleIngestSubmit}
              disabled={uploading || !selectedFile || !projectId}
              className="inline-flex items-center gap-2 rounded-lg bg-cyan-500 px-4 py-2 text-xs font-semibold uppercase tracking-wider text-slate-950 transition hover:bg-cyan-400 disabled:cursor-not-allowed disabled:opacity-40"
            >
              <UploadCloud className="h-4 w-4" />
              {uploading ? "Ingesting…" : "Ingest Snapshot"}
            </button>
          </div>
        </div>
      </div>
    </section>
  );
}
