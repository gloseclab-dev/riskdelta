"use client";

import { useState, type FormEvent } from "react";
import {
  Activity,
  FolderPlus,
  KeyRound,
  LogOut,
  RefreshCw,
  ShieldAlert,
  UserCheck,
  X,
} from "lucide-react";
import type {
  AuthUser,
  CreateProjectRequest,
  HealthResponse,
  ProjectEnvironment,
  ProjectScope,
} from "@/lib/types";

interface TopBarProps {
  user: AuthUser;
  projects: ProjectScope[];
  selectedProjectId: string;
  onSelectProject: (projectId: string) => void;
  onCreateProject: (payload: CreateProjectRequest) => Promise<void>;
  health: HealthResponse | null;
  healthError: string | null;
  onRefreshHealth: () => void;
  onOpenChangePassword: () => void;
  onLogout: () => void;
}

export function TopBar({
  user,
  projects,
  selectedProjectId,
  onSelectProject,
  onCreateProject,
  health,
  healthError,
  onRefreshHealth,
  onOpenChangePassword,
  onLogout,
}: TopBarProps) {
  const [showCreateForm, setShowCreateForm] = useState(false);
  const [name, setName] = useState("");
  const [environment, setEnvironment] = useState<ProjectEnvironment>("local");
  const [criticalityTier, setCriticalityTier] = useState(3);
  const [submitting, setSubmitting] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const selectedProject = projects.find((p) => p.id === selectedProjectId);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmed = name.trim();
    if (!trimmed) {
      setFormError("Project name is required.");
      return;
    }
    setSubmitting(true);
    setFormError(null);
    try {
      await onCreateProject({
        name: trimmed,
        environment,
        criticality_tier: criticalityTier,
      });
      setName("");
      setEnvironment("local");
      setCriticalityTier(3);
      setShowCreateForm(false);
    } catch (err) {
      setFormError(
        err instanceof Error ? err.message : "Failed to create project."
      );
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-obsidian/90 backdrop-blur-md">
      <div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-4 px-6 py-3.5">
        {/* Brand */}
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-cyan-500/40 bg-cyan-500/10 text-cyan-300 shadow-[0_0_20px_rgba(6,182,212,0.15)]">
            <ShieldAlert className="h-5 w-5" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <span className="text-base font-bold tracking-wider text-slate-100">
                RISKDELTA
              </span>
              <span className="rounded border border-cyan-500/30 bg-cyan-500/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-widest text-cyan-300">
                LOCAL-FIRST
              </span>
            </div>
            <p className="text-xs text-slate-400">
              See what changed. Understand the risk. Prove what improved.
            </p>
          </div>
        </div>

        {/* Project Controls & Health */}
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-2 rounded-lg border border-slate-800 bg-panel px-2.5 py-1.5">
            <label
              htmlFor="project-selector"
              className="text-xs font-medium uppercase tracking-wider text-slate-400"
            >
              Scope
            </label>
            <select
              id="project-selector"
              value={selectedProjectId}
              onChange={(e) => onSelectProject(e.target.value)}
              disabled={projects.length === 0}
              className="min-w-[190px] bg-transparent text-sm font-medium text-slate-100 focus:outline-none disabled:opacity-50"
            >
              {projects.length === 0 ? (
                <option value="" className="bg-panel text-slate-400">
                  No projects yet
                </option>
              ) : (
                projects.map((proj) => (
                  <option
                    key={proj.id}
                    value={proj.id}
                    className="bg-panel text-slate-100"
                  >
                    {proj.name} ({proj.environment} • T{proj.criticality_tier})
                  </option>
                ))
              )}
            </select>
            {selectedProject && (
              <span className="hidden rounded border border-slate-700 bg-slate-800/80 px-1.5 py-0.5 font-mono text-[11px] text-slate-300 sm:inline-block">
                {selectedProject.environment}
              </span>
            )}
          </div>

          <button
            type="button"
            onClick={() => setShowCreateForm((prev) => !prev)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3 py-2 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-500/20"
          >
            {showCreateForm ? (
              <>
                <X className="h-3.5 w-3.5" />
                Cancel
              </>
            ) : (
              <>
                <FolderPlus className="h-3.5 w-3.5" />
                New Project
              </>
            )}
          </button>

          {/* Backend Health Pill */}
          <button
            type="button"
            onClick={onRefreshHealth}
            title={
              healthError
                ? `Backend unreachable: ${healthError}`
                : "Click to re-check backend health"
            }
            className={`inline-flex items-center gap-2 rounded-full border px-3 py-1.5 text-xs font-medium transition ${
              health
                ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/15"
                : "border-rose-500/40 bg-rose-500/10 text-rose-300 hover:bg-rose-500/20"
            }`}
          >
            <span
              className={`h-2 w-2 rounded-full ${
                health
                  ? "animate-pulse bg-emerald-400"
                  : "bg-rose-400"
              }`}
            />
            <Activity className="h-3.5 w-3.5" />
            <span className="font-mono">
              {health
                ? `API ${health.status.toUpperCase()} • v${health.engine_version}`
                : "API OFFLINE"}
            </span>
            <RefreshCw className="h-3 w-3 opacity-70" />
          </button>

          {/* Authenticated User Controls */}
          <div className="flex items-center gap-1.5 rounded-lg border border-slate-800 bg-panel px-2.5 py-1">
            <span className="inline-flex items-center gap-1.5 pr-1 font-mono text-xs text-slate-200">
              <UserCheck className="h-3.5 w-3.5 text-cyan-400" />
              {user.username}
            </span>
            <button
              type="button"
              onClick={onOpenChangePassword}
              title="Change Password"
              className="inline-flex items-center gap-1 rounded border border-slate-700/80 bg-obsidian px-2 py-1 text-[11px] font-medium text-slate-300 transition hover:border-cyan-500/40 hover:text-cyan-200"
            >
              <KeyRound className="h-3 w-3" />
              <span className="hidden sm:inline">Password</span>
            </button>
            <button
              type="button"
              onClick={onLogout}
              title="Sign Out"
              className="inline-flex items-center gap-1 rounded border border-slate-700/80 bg-obsidian px-2 py-1 text-[11px] font-medium text-slate-300 transition hover:border-rose-500/40 hover:text-rose-200"
            >
              <LogOut className="h-3 w-3" />
              <span className="hidden sm:inline">Logout</span>
            </button>
          </div>
        </div>
      </div>

      {/* Inline New Project Bar */}
      {showCreateForm && (
        <div className="border-t border-slate-800/80 bg-panel/95">
          <form
            onSubmit={handleSubmit}
            className="mx-auto flex max-w-[1440px] flex-wrap items-end gap-3 px-6 py-3"
          >
            <div className="flex-1 min-w-[200px]">
              <label
                htmlFor="new-project-name"
                className="mb-1 block text-xs font-medium text-slate-400"
              >
                Project Name
              </label>
              <input
                id="new-project-name"
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g. payments-api"
                maxLength={128}
                className="w-full rounded-md border border-slate-700 bg-obsidian px-3 py-1.5 text-sm text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <div>
              <label
                htmlFor="new-project-env"
                className="mb-1 block text-xs font-medium text-slate-400"
              >
                Environment
              </label>
              <select
                id="new-project-env"
                value={environment}
                onChange={(e) =>
                  setEnvironment(e.target.value as ProjectEnvironment)
                }
                className="rounded-md border border-slate-700 bg-obsidian px-3 py-1.5 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
              >
                <option value="local">local</option>
                <option value="staging">staging</option>
                <option value="prod">prod</option>
              </select>
            </div>

            <div>
              <label
                htmlFor="new-project-tier"
                className="mb-1 block text-xs font-medium text-slate-400"
              >
                Criticality Tier
              </label>
              <select
                id="new-project-tier"
                value={criticalityTier}
                onChange={(e) => setCriticalityTier(Number(e.target.value))}
                className="rounded-md border border-slate-700 bg-obsidian px-3 py-1.5 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
              >
                <option value={1}>Tier 1 (Low)</option>
                <option value={2}>Tier 2</option>
                <option value={3}>Tier 3 (Standard)</option>
                <option value={4}>Tier 4 (High)</option>
                <option value={5}>Tier 5 (Mission Critical)</option>
              </select>
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="rounded-md bg-cyan-500 px-4 py-1.5 text-sm font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:opacity-50"
            >
              {submitting ? "Creating…" : "Create Scope"}
            </button>

            {formError && (
              <p className="w-full text-xs text-rose-400">{formError}</p>
            )}
          </form>
        </div>
      )}
    </header>
  );
}
