import type {
  AuthUser,
  ChangePasswordRequest,
  CreateProjectRequest,
  HealthResponse,
  LoginRequest,
  ProjectScope,
  ReportFormat,
  SecuritySnapshot,
  TemporalRiskDelta,
} from "./types";

const API_BASE = "/api/v1";

export class ApiError extends Error {
  readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

let unauthorizedHandler: (() => void) | null = null;

export function setUnauthorizedHandler(handler: (() => void) | null): void {
  unauthorizedHandler = handler;
}

async function parseErrorDetail(response: Response): Promise<string> {
  try {
    const data = (await response.json()) as { detail?: unknown };
    if (typeof data.detail === "string" && data.detail.trim().length > 0) {
      return data.detail;
    }
  } catch {
    // Fallback to HTTP status text if body is not JSON
  }
  return `Request failed with HTTP ${response.status}`;
}

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, {
    ...init,
    credentials: "include",
    headers: {
      Accept: "application/json",
      ...(init?.headers ?? {}),
    },
    cache: "no-store",
  });

  if (!response.ok) {
    if (response.status === 401 && path !== "/auth/login" && unauthorizedHandler) {
      unauthorizedHandler();
    }
    throw new ApiError(await parseErrorDetail(response), response.status);
  }

  return (await response.json()) as T;
}

export async function checkHealth(): Promise<HealthResponse> {
  return requestJson<HealthResponse>("/health");
}

export async function login(payload: LoginRequest): Promise<AuthUser> {
  return requestJson<AuthUser>("/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export async function logout(): Promise<void> {
  await requestJson<{ status: string }>("/auth/logout", {
    method: "POST",
  });
}

export async function getCurrentUser(): Promise<AuthUser> {
  return requestJson<AuthUser>("/auth/me");
}

export async function changePassword(
  payload: ChangePasswordRequest
): Promise<AuthUser> {
  return requestJson<AuthUser>("/auth/change-password", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export async function listProjects(): Promise<ProjectScope[]> {
  return requestJson<ProjectScope[]>("/projects");
}

export async function createProject(
  payload: CreateProjectRequest
): Promise<ProjectScope> {
  return requestJson<ProjectScope>("/projects", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export async function listSnapshots(
  projectId?: string
): Promise<SecuritySnapshot[]> {
  const query = projectId
    ? `?project_id=${encodeURIComponent(projectId)}`
    : "";
  return requestJson<SecuritySnapshot[]>(`/snapshots${query}`);
}

export interface UploadSnapshotInput {
  projectId: string;
  file: File;
  reportFormat?: ReportFormat | "";
  sourceCommitSha?: string;
  branch?: string;
}

export async function uploadSnapshotFile(
  input: UploadSnapshotInput
): Promise<SecuritySnapshot> {
  const formData = new FormData();
  formData.append("project_id", input.projectId);
  formData.append("file", input.file);

  if (input.reportFormat) {
    formData.append("report_format", input.reportFormat);
  }
  if (input.sourceCommitSha?.trim()) {
    formData.append("source_commit_sha", input.sourceCommitSha.trim());
  }
  if (input.branch?.trim()) {
    formData.append("branch", input.branch.trim());
  }

  const response = await fetch(`${API_BASE}/snapshots/upload`, {
    method: "POST",
    body: formData,
    credentials: "include",
    headers: { Accept: "application/json" },
    cache: "no-store",
  });

  if (!response.ok) {
    if (response.status === 401 && unauthorizedHandler) {
      unauthorizedHandler();
    }
    throw new ApiError(await parseErrorDetail(response), response.status);
  }

  return (await response.json()) as SecuritySnapshot;
}

export async function compareSnapshots(
  baselineSnapshotId: string,
  targetSnapshotId: string
): Promise<TemporalRiskDelta> {
  return requestJson<TemporalRiskDelta>("/deltas/compare", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      baseline_snapshot_id: baselineSnapshotId,
      target_snapshot_id: targetSnapshotId,
    }),
  });
}

export async function getProjectTimeline(
  projectId: string
): Promise<TemporalRiskDelta[]> {
  return requestJson<TemporalRiskDelta[]>(
    `/deltas/timeline/${encodeURIComponent(projectId)}`
  );
}
