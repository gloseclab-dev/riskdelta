<div align="center">
  <img src="docs/assets/logo.png" alt="RISKDELTA Logo" width="620" />

  <h3>Temporal Security Intelligence Platform — Evidence-Driven Risk Analysis</h3>

  <p>
    <img src="https://img.shields.io/badge/version-v0.2.0-22d3ee?style=flat-square" alt="Version" />
    <img src="https://img.shields.io/badge/Python-3.11%2B-3776ab?style=flat-square&logo=python&logoColor=white" alt="Python" />
    <img src="https://img.shields.io/badge/FastAPI-Backend-009688?style=flat-square&logo=fastapi&logoColor=white" alt="FastAPI" />
    <img src="https://img.shields.io/badge/Next.js-15-000000?style=flat-square&logo=next.js&logoColor=white" alt="Next.js" />
    <img src="https://img.shields.io/badge/SQLite-Local--First-003B57?style=flat-square&logo=sqlite&logoColor=white" alt="SQLite" />
    <img src="https://img.shields.io/badge/License-MIT-green?style=flat-square" alt="License" />
  </p>
</div>

---

## Overview

**RISKDELTA** is a local-first SecOps dashboard and temporal diff engine. Instead of static lists of repetitive scanner alerts, it ingests immutable security snapshots over time (`t0` vs `t1`), calculates the exact **Net Risk Delta**, and classifies every finding transition with deterministic fingerprinting.

---

## Why RISKDELTA? (The Problem & Solution)

Traditional security scanners (like Semgrep, Trivy, or CodeQL) act like a camera—every scan outputs a static, overwhelming list of alerts. When developers modify code, simple line shifts cause old vulnerabilities to appear as "new" findings, making it nearly impossible to prove whether application security is actually improving or degrading.

**RISKDELTA acts as a temporal security analyst** by comparing historical snapshots (`t0`) against new scans (`t1`):

- **Immutable Snapshots:** Every uploaded SARIF 2.1.0 or JSON report is stored as a point-in-time security snapshot.
- **Smart Fingerprinting:** Tracks each finding by rule, file, and code context rather than fragile line numbers—accurately distinguishing truly `NEW` vulnerabilities from `RELOCATED` (shifted lines), `PERSISTING` (unresolved debt), `REGRESSED` (reintroduced), or `DISAPPEARED` findings.
- **Severity-Weighted Net Risk Delta:** Fixing a `CRITICAL` secret leak (`-10.0`) while introducing a `MEDIUM` XSS issue (`+4.0`) yields a measurable **`-6.00` Net Risk Delta**, giving teams concrete proof of risk reduction.
- **100% Local-First Privacy:** Runs completely offline with SQLite persistence and automatic secret redaction on ingest—sensitive source code and credentials never leave your machine.

## Interface Walkthrough & Key Capabilities

### 1. Local Report Ingestion & Security Posture Overview

![RISKDELTA Dashboard & Report Ingestion](docs/assets/dashboard-ingestion.png)

- **Offline Report Ingestion:** Drag-and-drop or upload **SARIF 2.1.0** (Semgrep, Trivy, CodeQL) or native **RISKDELTA JSON** reports directly to `POST /api/v1/snapshots/upload` with branch and optional commit SHA metadata.
- **Zero-Cloud Privacy:** Runs 100% locally with automatic secret redaction during ingestion and a seeded local workspace account (`riskdelta`) featuring one-click password rotation.
- **Actionable KPI Cards:** Computes real-time metrics across snapshots rather than raw alert counts:
  - **Total Findings & Risk Score:** Displays active finding volume alongside weighted risk exposure (e.g., `4` findings, `17.88` risk).
  - **Net Risk Delta (`Mixed Posture Shift`):** Highlights true risk movement (`-6.00`, from `23.9` down to `17.9`) even when total alert counts rise.
  - **State Breakdown:** Separates `NEW`, `REGRESSED`, `PERSISTING` (including `relocated` count), and `DISAPPEARED (UNVERIFIED)` findings at a glance.

---

### 2. Temporal Risk Timeline

![RISKDELTA Temporal Risk Timeline](docs/assets/temporal-timeline.png)

- **Arbitrary Snapshot Comparison:** Select any historical baseline (`t0`) and compare it against any target snapshot (`t1`) directly from the timeline header.
- **Dual-Signal Visualization:** Plots overall risk score progression (line curve from `23.9` to `17.9`) overlaid with snapshot finding volume bars (`#1` vs `#2`).
- **Sequential Transitions:** Surfaces step-by-step risk deltas (`#1 -> #2: -6.00`) so security teams can prove whether remediation efforts measurably reduced exposure.

---

### 3. Interactive Delta Diff Inspector

![RISKDELTA Interactive Delta Diff Inspector](docs/assets/delta-diff-inspector.png)

- **Transition & Severity Filtering:** Filter findings instantaneously by lifecycle state (`All`, `New`, `Regressed`, `Persisting`, `Relocated`, `Disappeared (Unverified)`, `Suppressed`), severity tier, rule ID, normalized file path, or fingerprint hash.
- **Line-Shift Aware Fingerprinting (`RELOCATED`):** Detects when an existing vulnerability moves inside a modified file (e.g., `app/utils/runner.py: lines 20 -> 27`) without generating false-positive "new" alerts.
- **Per-Finding Risk Attribution:** Shows the exact risk impact of each transition—such as removing a critical hardcoded cloud credential (`-10.00`), introducing a medium XSS flaw (`+4.00`), carrying forward persistent SQL injection debt (`0.00`), or tracking suppressed legacy rules.

---

## Architecture & Tech Stack

| Layer | Technology |
| :--- | :--- |
| **Core Engine** | Python 3.11+, SARIF 2.1.0 Parser, Deterministic Fingerprinting & Temporal Diff Engine |
| **Backend API** | FastAPI, Uvicorn, SQLite (Local-First Persistence) |
| **Frontend UI** | Next.js 15 (App Router), TypeScript, Tailwind CSS |
| **Security & Auth** | `hashlib.scrypt` Password Hashing, Brute-Force Rate Limiting, Revocable `HttpOnly` / `SameSite=Lax` Cookies, Next.js Same-Origin Proxy |

---

## Quick Start (Local)

**Requirements:** Python 3.11+, Node.js 18.18+ (required by Next.js 15) and npm.

### 1. Start the Backend (FastAPI)

```bash
python -m venv .venv

# Linux / macOS
source .venv/bin/activate
# Windows PowerShell
# .\.venv\Scripts\Activate.ps1

pip install -e ".[dev]"
cp .env.example .env        # optional: local overrides
uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```

### 2. Start the Frontend (Next.js)

```bash
cd frontend
npm install
npm run dev
```

Open <http://localhost:3000> and sign in with the seeded local account
(`riskdelta` / `riskdelta`). You will be prompted to change the default password.

> [!NOTE]
> **Windows PowerShell users:** if PowerShell blocks `npm.ps1` with an execution policy error
> (`UnauthorizedAccess`), either call `npm.cmd` directly (`npm.cmd install`, `npm.cmd run dev`)
> or allow local scripts for your user once:
>
> ```powershell
> Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
> ```

> [!WARNING]
> The default credentials are for local use only. Change the password on first login and do not
> expose the backend to a network without setting `RISKDELTA_DEFAULT_PASSWORD` and
> `RISKDELTA_COOKIE_SECURE=true` behind HTTPS.

## Development

```bash
pytest          # run the test suite
ruff check .    # lint
mypy engine backend   # type-check
```

## License

Released under the [MIT License](LICENSE).
