"use client";

import { useCallback, useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { AlertCircle, KeyRound, ShieldCheck } from "lucide-react";
import {
  ApiError,
  checkHealth,
  compareSnapshots,
  createProject,
  getCurrentUser,
  getProjectTimeline,
  listProjects,
  listSnapshots,
  logout,
  setUnauthorizedHandler,
  uploadSnapshotFile,
} from "@/lib/api-client";
import type {
  AuthUser,
  CreateProjectRequest,
  HealthResponse,
  ProjectScope,
  ReportFormat,
  SecuritySnapshot,
  TemporalRiskDelta,
} from "@/lib/types";
import { ChangePasswordModal } from "./ChangePasswordModal";
import { DeltaDiffInspector } from "./DeltaDiffInspector";
import { IngestionPanel } from "./IngestionPanel";
import { KpiCards } from "./KpiCards";
import { TemporalTimeline } from "./TemporalTimeline";
import { TopBar } from "./TopBar";

export function RiskDashboard() {
  const router = useRouter();
  const [user, setUser] = useState<AuthUser | null>(null);
  const [authChecking, setAuthChecking] = useState(true);
  const [changePwOpen, setChangePwOpen] = useState(false);

  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);
  const [projects, setProjects] = useState<ProjectScope[]>([]);
  const [selectedProjectId, setSelectedProjectId] = useState<string>("");
  const [snapshots, setSnapshots] = useState<SecuritySnapshot[]>([]);
  const [timelineDeltas, setTimelineDeltas] = useState<TemporalRiskDelta[]>([]);
  const [baselineId, setBaselineId] = useState<string>("");
  const [targetId, setTargetId] = useState<string>("");
  const [activeDelta, setActiveDelta] = useState<TemporalRiskDelta | null>(null);
  const [comparing, setComparing] = useState(false);
  const [dashboardError, setDashboardError] = useState<string | null>(null);

  useEffect(() => {
    setUnauthorizedHandler(() => {
      setUser(null);
      router.replace("/login");
    });
    return () => setUnauthorizedHandler(null);
  }, [router]);

  const refreshHealth = useCallback(async () => {
    try {
      const status = await checkHealth();
      setHealth(status);
      setHealthError(null);
    } catch (err) {
      setHealth(null);
      setHealthError(
        err instanceof Error ? err.message : "Unable to reach FastAPI backend."
      );
    }
  }, []);

  const loadComparison = useCallback(
    async (baseId: string, tgtId: string) => {
      if (!baseId || !tgtId) {
        setActiveDelta(null);
        return;
      }
      setComparing(true);
      setDashboardError(null);
      try {
        const delta = await compareSnapshots(baseId, tgtId);
        setActiveDelta(delta);
      } catch (err) {
        setDashboardError(
          err instanceof Error ? err.message : "Failed to compare snapshots."
        );
      } finally {
        setComparing(false);
      }
    },
    []
  );

  const loadProjectData = useCallback(
    async (projectId: string) => {
      if (!projectId) {
        setSnapshots([]);
        setTimelineDeltas([]);
        setBaselineId("");
        setTargetId("");
        setActiveDelta(null);
        return;
      }

      try {
        const [snaps, timeline] = await Promise.all([
          listSnapshots(projectId),
          getProjectTimeline(projectId),
        ]);
        setSnapshots(snaps);
        setTimelineDeltas(timeline);

        if (snaps.length >= 2) {
          const nextBase = snaps[snaps.length - 2]!.id;
          const nextTarget = snaps[snaps.length - 1]!.id;
          setBaselineId(nextBase);
          setTargetId(nextTarget);
          await loadComparison(nextBase, nextTarget);
        } else if (snaps.length === 1) {
          setBaselineId(snaps[0]!.id);
          setTargetId(snaps[0]!.id);
          setActiveDelta(null);
        } else {
          setBaselineId("");
          setTargetId("");
          setActiveDelta(null);
        }
      } catch (err) {
        setDashboardError(
          err instanceof Error
            ? err.message
            : "Failed to load project snapshots."
        );
      }
    },
    [loadComparison]
  );

  useEffect(() => {
    void refreshHealth();
    const timer = setInterval(() => {
      void refreshHealth();
    }, 30000);
    return () => clearInterval(timer);
  }, [refreshHealth]);

  useEffect(() => {
    let active = true;
    async function bootstrapSession() {
      try {
        const currentUser = await getCurrentUser();
        if (!active) {
          return;
        }
        setUser(currentUser);
        const list = await listProjects();
        if (!active) {
          return;
        }
        setProjects(list);
        if (list.length > 0) {
          const firstId = list[0]!.id;
          setSelectedProjectId(firstId);
          await loadProjectData(firstId);
        }
      } catch (err) {
        if (!active) {
          return;
        }
        if (err instanceof ApiError && err.status === 401) {
          router.replace("/login");
          return;
        }
        setDashboardError(
          err instanceof Error
            ? err.message
            : "Unable to initialize local session."
        );
      } finally {
        if (active) {
          setAuthChecking(false);
        }
      }
    }
    void bootstrapSession();
    return () => {
      active = false;
    };
  }, [loadProjectData, router]);

  async function handleSelectProject(projectId: string) {
    setSelectedProjectId(projectId);
    setDashboardError(null);
    await loadProjectData(projectId);
  }

  async function handleCreateProject(payload: CreateProjectRequest) {
    const created = await createProject(payload);
    setProjects((prev) => [...prev, created]);
    setSelectedProjectId(created.id);
    await loadProjectData(created.id);
  }

  async function handleUploadReport(input: {
    projectId: string;
    file: File;
    reportFormat?: ReportFormat | "";
    sourceCommitSha?: string;
    branch?: string;
  }): Promise<SecuritySnapshot> {
    const snap = await uploadSnapshotFile(input);
    await loadProjectData(input.projectId);
    return snap;
  }

  async function handleSelectPair(nextBaseId: string, nextTargetId: string) {
    setBaselineId(nextBaseId);
    setTargetId(nextTargetId);
    await loadComparison(nextBaseId, nextTargetId);
  }

  async function handleLogout() {
    try {
      await logout();
    } finally {
      setUser(null);
      router.replace("/login");
    }
  }

  if (authChecking || !user) {
    return (
      <div className="flex min-h-screen items-center justify-center secops-grid-bg px-4">
        <div className="rounded-xl border border-slate-800 bg-panel/90 px-6 py-5 text-center shadow-xl">
          <div className="mx-auto mb-2 flex h-9 w-9 items-center justify-center rounded-lg border border-cyan-500/30 bg-cyan-500/10 text-cyan-300">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <p className="font-mono text-xs text-slate-300">
            {authChecking
              ? "Verifying local session…"
              : dashboardError ?? "Redirecting to sign in…"}
          </p>
        </div>
      </div>
    );
  }

  const selectedProject = projects.find((p) => p.id === selectedProjectId);
  const baselineSnapshot =
    snapshots.find((s) => s.id === baselineId) ?? null;
  const targetSnapshot =
    snapshots.find((s) => s.id === targetId) ??
    snapshots[snapshots.length - 1] ??
    null;

  return (
    <div className="min-h-screen secops-grid-bg">
      <TopBar
        user={user}
        projects={projects}
        selectedProjectId={selectedProjectId}
        onSelectProject={(id) => void handleSelectProject(id)}
        onCreateProject={handleCreateProject}
        health={health}
        healthError={healthError}
        onRefreshHealth={() => void refreshHealth()}
        onOpenChangePassword={() => setChangePwOpen(true)}
        onLogout={() => void handleLogout()}
      />

      {/* Non-blocking reminder when using seeded default password */}
      {user.is_default_password && (
        <div className="border-b border-amber-500/30 bg-amber-500/10">
          <div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-3 px-6 py-2 text-xs text-amber-200">
            <div className="flex items-center gap-2">
              <KeyRound className="h-3.5 w-3.5 shrink-0 text-amber-400" />
              <span>
                You are signed in with the seeded default password. You can
                rotate it anytime to lock down your local workspace.
              </span>
            </div>
            <button
              type="button"
              onClick={() => setChangePwOpen(true)}
              className="rounded border border-amber-400/50 bg-amber-500/20 px-2.5 py-1 font-semibold text-amber-100 transition hover:bg-amber-500/30"
            >
              Change Password
            </button>
          </div>
        </div>
      )}

      <main className="mx-auto flex max-w-[1440px] flex-col gap-5 px-6 py-6">
        {(healthError || dashboardError) && (
          <div className="flex items-center gap-2.5 rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-200">
            <AlertCircle className="h-4 w-4 shrink-0 text-rose-400" />
            <span>
              {dashboardError ??
                `Backend API offline (${healthError}). Start FastAPI with: uvicorn backend.app.main:app --host 127.0.0.1 --port 8000`}
            </span>
          </div>
        )}

        <IngestionPanel
          projectId={selectedProjectId}
          projectName={selectedProject?.name}
          onUpload={handleUploadReport}
        />

        <KpiCards delta={activeDelta} targetSnapshot={targetSnapshot} />

        <TemporalTimeline
          snapshots={snapshots}
          timelineDeltas={timelineDeltas}
          baselineId={baselineId}
          targetId={targetId}
          onSelectPair={(b, t) => void handleSelectPair(b, t)}
          comparing={comparing}
        />

        <DeltaDiffInspector
          delta={activeDelta}
          baselineSnapshot={baselineSnapshot}
          targetSnapshot={targetSnapshot}
        />
      </main>

      <ChangePasswordModal
        open={changePwOpen}
        onClose={() => setChangePwOpen(false)}
        onPasswordChanged={(updated) => setUser(updated)}
      />
    </div>
  );
}
