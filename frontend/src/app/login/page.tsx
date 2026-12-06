"use client";

import {
  useCallback,
  useEffect,
  useState,
  type FormEvent,
  type KeyboardEvent,
} from "react";
import { useRouter } from "next/navigation";
import {
  AlertCircle,
  AlertTriangle,
  ArrowRight,
  Database,
  Eye,
  EyeOff,
  FileCode2,
  GitCompare,
  Loader2,
  Lock,
  ShieldAlert,
  ShieldCheck,
  TrendingDown,
  User,
  WifiOff,
} from "lucide-react";
import {
  ApiError,
  checkHealth,
  getCurrentUser,
  login,
} from "@/lib/api-client";
import type { HealthResponse } from "@/lib/types";

export default function LoginPage() {
  const router = useRouter();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [capsLockOn, setCapsLockOn] = useState(false);
  const [checkingSession, setCheckingSession] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthChecked, setHealthChecked] = useState(false);

  const probeHealth = useCallback(async () => {
    try {
      const status = await checkHealth();
      setHealth(status);
    } catch {
      setHealth(null);
    } finally {
      setHealthChecked(true);
    }
  }, []);

  useEffect(() => {
    void probeHealth();
  }, [probeHealth]);

  useEffect(() => {
    let active = true;
    async function verifyExistingSession() {
      try {
        await getCurrentUser();
        if (active) {
          router.replace("/");
        }
      } catch {
        // Not authenticated yet — render login form
      } finally {
        if (active) {
          setCheckingSession(false);
        }
      }
    }
    void verifyExistingSession();
    return () => {
      active = false;
    };
  }, [router]);

  function handlePasswordKeyEvent(event: KeyboardEvent<HTMLInputElement>) {
    setCapsLockOn(event.getModifierState("CapsLock"));
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmedUser = username.trim();
    if (!trimmedUser || !password) {
      setError("Enter both username and password.");
      return;
    }

    setSubmitting(true);
    setError(null);
    try {
      await login({ username: trimmedUser, password });
      router.replace("/");
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.message);
      } else {
        setError(
          "Unable to reach the local RISKDELTA API. Verify the FastAPI server is running."
        );
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="grid min-h-screen bg-[#06090F] text-slate-200 lg:grid-cols-12">
      {/* Left Showcase Panel */}
      <aside className="relative hidden overflow-hidden border-r border-white/[0.07] bg-[#06090F] lg:col-span-7 lg:flex lg:flex-col lg:justify-between lg:p-12 xl:p-16">
        <div className="pointer-events-none absolute inset-0 secops-dot-matrix opacity-80" />
        <div className="pointer-events-none absolute inset-0 secops-spotlight" />

        {/* Brand Header */}
        <div className="relative z-10 flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-400/35 bg-cyan-500/10 text-cyan-300 shadow-[0_0_24px_rgba(6,182,212,0.2)]">
            <ShieldAlert className="h-5 w-5" />
          </div>
          <div className="flex items-center gap-2.5">
            <span className="text-base font-bold tracking-[0.18em] text-slate-100">
              RISKDELTA
            </span>
            <span className="rounded-full border border-white/10 bg-white/[0.04] px-2.5 py-0.5 font-mono text-[10px] font-medium uppercase tracking-widest text-cyan-300">
              LOCAL WORKSPACE
            </span>
          </div>
        </div>

        {/* Hero + Live Delta Preview */}
        <div className="relative z-10 my-auto max-w-xl space-y-8 py-8">
          <div className="space-y-3">
            <p className="font-mono text-xs font-medium uppercase tracking-[0.2em] text-cyan-400/90">
              Evidence-Driven Posture Analysis
            </p>
            <h1 className="text-3xl font-semibold tracking-tight text-white xl:text-4xl">
              Temporal Security Intelligence
            </h1>
            <p className="max-w-lg text-sm leading-relaxed text-slate-400">
              See what changed. Understand the risk. Prove what improved.
              Compare immutable local scan snapshots with deterministic finding
              fingerprints and automatic secret redaction.
            </p>
          </div>

          {/* Glassmorphic Live Delta Preview Card */}
          <div className="rounded-2xl border border-white/10 bg-white/[0.03] p-5 shadow-[0_24px_60px_rgba(0,0,0,0.5)] backdrop-blur-xl">
            <div className="mb-4 flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.07] pb-3.5">
              <div className="flex items-center gap-2">
                <GitCompare className="h-4 w-4 text-cyan-300" />
                <span className="font-mono text-xs font-medium text-slate-200">
                  Live Delta Preview
                </span>
                <span className="rounded bg-white/[0.05] px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                  t₀ main@8f3a1c → t₁ main@c92d4e
                </span>
              </div>
              <span className="inline-flex items-center gap-1 rounded-full border border-emerald-400/30 bg-emerald-500/15 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-emerald-300">
                <TrendingDown className="h-3 w-3" />
                -14% Net Risk
              </span>
            </div>

            {/* Transition Summary Badges */}
            <div className="mb-4 flex flex-wrap items-center gap-2">
              <span className="rounded-md border border-rose-500/35 bg-rose-500/15 px-2 py-0.5 font-mono text-[11px] font-semibold text-rose-300">
                2 NEW
              </span>
              <span className="rounded-md border border-fuchsia-500/35 bg-fuchsia-500/15 px-2 py-0.5 font-mono text-[11px] font-semibold text-fuchsia-300">
                1 REGRESSED
              </span>
              <span className="rounded-md border border-emerald-500/35 bg-emerald-500/15 px-2 py-0.5 font-mono text-[11px] font-semibold text-emerald-300">
                5 RESOLVED
              </span>
              <span className="ml-auto font-mono text-[11px] text-slate-500">
                26.5 → 22.8 risk pts
              </span>
            </div>

            {/* Sample Deterministic Rows */}
            <div className="space-y-2 font-mono text-xs">
              <div className="flex items-center justify-between rounded-lg border border-white/[0.06] bg-black/25 px-3 py-2">
                <div className="flex items-center gap-2.5 overflow-hidden">
                  <span className="shrink-0 rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-emerald-300">
                    RESOLVED
                  </span>
                  <span className="truncate text-slate-300">
                    app/config/settings.py
                  </span>
                </div>
                <span className="shrink-0 text-emerald-300">-10.00</span>
              </div>

              <div className="flex items-center justify-between rounded-lg border border-white/[0.06] bg-black/25 px-3 py-2">
                <div className="flex items-center gap-2.5 overflow-hidden">
                  <span className="shrink-0 rounded bg-cyan-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-cyan-300">
                    RELOCATED
                  </span>
                  <span className="truncate text-slate-300">
                    app/utils/runner.py
                  </span>
                  <span className="shrink-0 text-[10px] text-slate-500">
                    L20 → L27
                  </span>
                </div>
                <span className="shrink-0 text-slate-400">0.00</span>
              </div>

              <div className="flex items-center justify-between rounded-lg border border-white/[0.06] bg-black/25 px-3 py-2">
                <div className="flex items-center gap-2.5 overflow-hidden">
                  <span className="shrink-0 rounded bg-rose-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-rose-300">
                    NEW
                  </span>
                  <span className="truncate text-slate-300">
                    app/web/render.py
                  </span>
                </div>
                <span className="shrink-0 text-rose-300">+6.40</span>
              </div>
            </div>
          </div>
        </div>

        {/* Bottom Trust Pills */}
        <div className="relative z-10 flex flex-wrap items-center gap-2.5">
          <span className="inline-flex items-center gap-1.5 rounded-full border border-white/10 bg-white/[0.03] px-3 py-1 text-xs text-slate-300">
            <Database className="h-3.5 w-3.5 text-cyan-400" />
            Local-First SQLite
          </span>
          <span className="inline-flex items-center gap-1.5 rounded-full border border-white/10 bg-white/[0.03] px-3 py-1 text-xs text-slate-300">
            <FileCode2 className="h-3.5 w-3.5 text-emerald-400" />
            SARIF 2.1.0 Native
          </span>
          <span className="inline-flex items-center gap-1.5 rounded-full border border-white/10 bg-white/[0.03] px-3 py-1 text-xs text-slate-300">
            <ShieldCheck className="h-3.5 w-3.5 text-cyan-300" />
            Zero Cloud Egress
          </span>
        </div>
      </aside>

      {/* Right Auth Panel */}
      <main className="relative flex flex-col items-center justify-center bg-[#070b14] px-4 py-10 sm:px-8 lg:col-span-5">
        <div className="pointer-events-none absolute inset-0 secops-grid-bg opacity-45 lg:hidden" />

        <div className="relative z-10 w-full max-w-md">
          {/* Mobile-only compact brand header */}
          <div className="mb-6 flex items-center justify-center gap-2.5 lg:hidden">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-cyan-500/40 bg-cyan-500/10 text-cyan-300">
              <ShieldAlert className="h-5 w-5" />
            </div>
            <span className="text-lg font-bold tracking-[0.16em] text-white">
              RISKDELTA
            </span>
          </div>

          <div className="rounded-2xl border border-white/10 bg-[#0b1120]/95 p-7 shadow-[0_24px_80px_rgba(0,0,0,0.65)] backdrop-blur-xl sm:p-9">
            {/* Live Local Engine Status Pill */}
            <div className="mb-6 flex items-center justify-between gap-2">
              <button
                type="button"
                onClick={() => void probeHealth()}
                title="Click to re-check local FastAPI backend health"
                className={`inline-flex items-center gap-2 rounded-full border px-3 py-1 font-mono text-[11px] font-medium transition ${
                  !healthChecked
                    ? "border-slate-700 bg-slate-800/70 text-slate-400"
                    : health
                      ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/15"
                      : "border-rose-500/35 bg-rose-500/10 text-rose-300 hover:bg-rose-500/15"
                }`}
              >
                {!healthChecked ? (
                  <>
                    <span className="h-2 w-2 animate-pulse rounded-full bg-slate-400" />
                    <span>Checking Local Engine…</span>
                  </>
                ) : health ? (
                  <>
                    <span className="h-2 w-2 animate-pulse rounded-full bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.8)]" />
                    <span>Local Engine Online • v{health.engine_version}</span>
                  </>
                ) : (
                  <>
                    <WifiOff className="h-3 w-3 text-rose-400" />
                    <span>Backend Offline — Start FastAPI on :8000</span>
                  </>
                )}
              </button>
            </div>

            <div className="mb-6">
              <h2 className="text-xl font-semibold tracking-tight text-white">
                Sign in to workspace
              </h2>
              <p className="mt-1 text-xs text-slate-400">
                Authenticate against your local RISKDELTA instance.
              </p>
            </div>

            {checkingSession ? (
              <div className="flex items-center justify-center gap-2 py-10 font-mono text-xs text-slate-400">
                <Loader2 className="h-4 w-4 animate-spin text-cyan-400" />
                <span>Verifying local session…</span>
              </div>
            ) : (
              <form onSubmit={handleSubmit} className="space-y-4">
                <div>
                  <label
                    htmlFor="login-username"
                    className="mb-1.5 block text-xs font-medium text-slate-300"
                  >
                    Username
                  </label>
                  <div className="relative">
                    <User className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
                    <input
                      id="login-username"
                      type="text"
                      autoComplete="username"
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                      placeholder="riskdelta"
                      className="w-full rounded-lg border border-white/10 bg-[#06090F] py-2.5 pl-9 pr-3 text-sm text-slate-100 placeholder-slate-500 shadow-inner transition focus:border-cyan-400/70 focus:outline-none focus:ring-2 focus:ring-cyan-500/20"
                    />
                  </div>
                </div>

                <div>
                  <label
                    htmlFor="login-password"
                    className="mb-1.5 block text-xs font-medium text-slate-300"
                  >
                    Password
                  </label>
                  <div className="relative">
                    <Lock className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
                    <input
                      id="login-password"
                      type={showPassword ? "text" : "password"}
                      autoComplete="current-password"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      onKeyDown={handlePasswordKeyEvent}
                      onKeyUp={handlePasswordKeyEvent}
                      placeholder="••••••••••••"
                      className="w-full rounded-lg border border-white/10 bg-[#06090F] py-2.5 pl-9 pr-10 text-sm text-slate-100 placeholder-slate-500 shadow-inner transition focus:border-cyan-400/70 focus:outline-none focus:ring-2 focus:ring-cyan-500/20"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((prev) => !prev)}
                      aria-label={
                        showPassword ? "Hide password" : "Show password"
                      }
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 rounded p-1 text-slate-400 transition hover:bg-white/[0.06] hover:text-slate-200"
                    >
                      {showPassword ? (
                        <EyeOff className="h-4 w-4" />
                      ) : (
                        <Eye className="h-4 w-4" />
                      )}
                    </button>
                  </div>

                  {capsLockOn && (
                    <div className="mt-1.5 flex items-center gap-1.5 text-[11px] font-medium text-amber-300">
                      <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                      <span>Caps Lock is on</span>
                    </div>
                  )}
                </div>

                {error && (
                  <div
                    role="alert"
                    className="flex items-start gap-2 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2.5 text-xs text-rose-200"
                  >
                    <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
                    <span>{error}</span>
                  </div>
                )}

                <button
                  type="submit"
                  disabled={submitting}
                  className="group relative mt-1 flex w-full items-center justify-center gap-2 rounded-lg bg-gradient-to-r from-cyan-400 via-cyan-500 to-emerald-400 px-4 py-2.5 text-sm font-semibold text-slate-950 shadow-[inset_0_1px_0_rgba(255,255,255,0.45),0_10px_28px_rgba(6,182,212,0.22)] transition hover:brightness-105 focus:outline-none focus:ring-2 focus:ring-cyan-400/50 disabled:cursor-not-allowed disabled:opacity-60"
                >
                  {submitting ? (
                    <>
                      <Loader2 className="h-4 w-4 animate-spin" />
                      <span>Authenticating...</span>
                    </>
                  ) : (
                    <>
                      <span>Sign In</span>
                      <ArrowRight className="h-4 w-4 transition-transform group-hover:translate-x-0.5" />
                    </>
                  )}
                </button>
              </form>
            )}

            <div className="mt-6 border-t border-white/[0.07] pt-4 text-center font-mono text-[11px] text-slate-500">
              Encrypted Scrypt Auth • HttpOnly Session • Rate-Limited
            </div>
          </div>
        </div>
      </main>
    </div>
  );
}
