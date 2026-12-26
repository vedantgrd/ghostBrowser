<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:0f172a,50:1e3a8a,100:6d28d9&height=280&section=header&text=GhostBrowser&fontSize=68&fontColor=ffffff&animation=fadeIn&fontAlign=50&fontAlignY=33&desc=Forensic%20Reconstruction%20of%20Deleted%20Browser%20Activity&descAlign=50&descAlignY=58&descSize=20" alt="GhostBrowser banner" width="100%"/>

### 🕵️ *Clearing browser history removes the index — rarely the evidence.*

**See What History Tried to Hide. Reconstruct an evidence-backed timeline from what remains.**

<br/>

[![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Python](https://img.shields.io/badge/Python-3.11+-3776ab?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![React 18](https://img.shields.io/badge/React-18.3-61dafb?style=for-the-badge&logo=react&logoColor=black)](https://react.dev/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.6-3178c6?style=for-the-badge&logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![SQLite](https://img.shields.io/badge/SQLite-Forensics-003b57?style=for-the-badge&logo=sqlite&logoColor=white)](https://www.sqlite.org/)
[![React Flow](https://img.shields.io/badge/React_Flow-Graph-6d28d9?style=for-the-badge&logo=react&logoColor=white)](https://reactflow.dev/)
[![Electron](https://img.shields.io/badge/Electron-Desktop-47848f?style=for-the-badge&logo=electron&logoColor=white)](https://www.electronjs.org/)

<br/>

[**🎯 Why**](#-why-ghostbrowser-exists) &nbsp;•&nbsp;
[**✨ Features**](#-features) &nbsp;•&nbsp;
[**📸 Tour**](#-visual-tour) &nbsp;•&nbsp;
[**🏗️ Architecture**](#️-architecture) &nbsp;•&nbsp;
[**🚀 Quick Start**](#-quick-start) &nbsp;•&nbsp;
[**🧪 Testing**](#-synthetic-scenarios--testing) &nbsp;•&nbsp;
[**⚖️ Integrity**](#️-known-limitations--forensic-integrity)

</div>

<br/>

## 📖 What is GhostBrowser?

**GhostBrowser** is a defensive digital forensics and incident investigation platform that reconstructs potentially suspicious user activity from browser artifacts — including **deleted or modified browsing history, cookies, caches, downloads, session data, and local storage**.

Instead of acting as a simple browser history viewer, GhostBrowser correlates surviving and recoverable remnants across independent browser components into a unified, evidence-backed timeline while explicitly distinguishing what is **confirmed**, **recovered**, **correlated**, and **uncertain**.

<div align="center">

| 🔒 **Read-only evidence** | 🧬 **SQLite recovery** | 🕸️ **Correlation graph** | 🕒 **Unified timeline** | 📄 **Forensic reports** |
|:---:|:---:|:---:|:---:|:---:|
| SHA-256 chain of custody | Freelist, unalloc & WAL carving | Interactive React Flow links | Story Mode & UTC precision | PDF, JSON & CSV exports |

</div>

---

## 🎯 Why GhostBrowser Exists

When someone deletes their browsing history, clears cookies, and closes the browser, opening the History tab shows nothing. Yet browsers persist metadata across multiple databases, journals, caches, and storage layers.

| 😵 The Problem | 🛡️ The GhostBrowser Fix |
|---|---|
| **History deletion hides context.** Standard history viewers only query surviving rows in `urls` / `moz_places`. | Inspects SQLite freelists, B-tree unallocated space, row-ID gaps, `-wal` frames, and `-journal` files to recover residual records. |
| **Isolated artifacts mislead investigators.** A single cache entry or cookie doesn't prove a user visited a site. | Cross-artifact **Correlation Engine** links domains, URLs, origins, and timestamps across all browser stores with explicit confidence scores. |
| **Evidence integrity is fragile.** Opening original browser databases directly can trigger journal replay or alter timestamps. | Creates isolated **read-only working copies**, hashes every file with SHA-256, runs `PRAGMA quick_check`, and logs every operation. |
| **Raw cookie/token exposure.** Forensic dumps often leak sensitive session secrets in reports. | Automatic **secret redaction** hides raw cookie values and sensitive query parameters by default. |

> [!TIP]
> **The GhostBrowser Principle:** *"A deleted browsing record is only one missing piece. GhostBrowser looks for the pieces that remain."*

---

## ✨ Features

### 🔬 Core Forensic Engine

| | Feature | What it does |
|:-:|---|---|
| 🔒 | **Read-Only Acquisition** | Never modifies original evidence files. Computes SHA-256 hashes, verifies SQLite integrity, and maintains a persistent chain-of-custody audit log. |
| 🌐 | **Multi-Browser Parsers** | Native read-only parsers for **Google Chrome**, **Microsoft Edge** (WebKit μs timestamps), and **Mozilla Firefox** (`places.sqlite` / `cookies.sqlite`, PRTime μs timestamps). |
| 🧬 | **Deleted History Reconstruction** | Parses SQLite headers (`freelist_count`), walks freelist pages, scans B-tree leaf unallocated space, detects row-ID gaps, and carves `-wal` frames & `-journal` files while preserving exact byte offsets. |
| 🍪 | **Cookie Forensics** | Extracts domain, cookie name, timestamps, `Secure`/`HttpOnly`/`SameSite` flags, and flags weak auth cookies while **redacting raw values by default**. |
| 💾 | **Cache, Session & Storage** | Correlates cached resource metadata, previously open/closed session restore tabs, local storage origins, and download records (never executing imported files). |

### 🧠 Intelligence & Reconstruction

| | Feature | What it does |
|:-:|---|---|
| 🕸️ | **Evidence Correlation Graph** | Interactive **React Flow** graph linking history (surviving or recovered) to cookies, cache, downloads, sessions, and storage. Click any node to inspect provenance and byte offsets. |
| 🚨 | **Suspicious Activity Detection** | Transparent rule-based engine flagging watchlisted domains, risky download extensions, selective history deletion corroborated by remnants, SQLite deletion indicators, and weak session-cookie flags. |
| 🕒 | **Activity Timeline & Story Mode** | Chronological UTC reconstruction with explicit timestamp precision (`exact`, `approximate`, `missing`) and an auto-generated, evidence-linked investigation narrative. |
| 🤖 | **AI Investigation Assistant** | Offline evidence-grounded query engine that cites exact artifact IDs, distinguishes facts from uncertainty, and never sends raw browsing data externally. |
| 📄 | **Forensic Report Generation** | Exports **PDF**, **JSON**, and **CSV** reports with SHA-256 hashes, recovered records, findings, reconstructed timeline, audit trail, and technical limitations disclaimer. |

### 🔄 Forensic Investigation Pipeline

```mermaid
stateDiagram-v2
    direction LR
    [*] --> ACQUIRED: Import evidence (read-only + SHA-256)
    ACQUIRED --> EXTRACTED: Parse Chrome / Edge / Firefox artifacts
    EXTRACTED --> RECOVERED: Inspect freelists, WAL frames & journals
    RECOVERED --> CORRELATED: Link URLs, domains & origins
    CORRELATED --> FLAGGED: Evaluate detection rules
    FLAGGED --> TIMELINE: Reconstruct UTC timeline & Story Mode
    TIMELINE --> REPORTED: Export PDF / JSON / CSV + Audit Log
    REPORTED --> [*]
```

---

## 📸 Visual Tour

> Click any section to expand. Screenshots live in [`docs/screenshots/`](docs/screenshots) and were captured against the labeled synthetic `deleted_history_chrome` test scenario.

<details open>
<summary><b>📊 Command Center & History Reconstruction</b></summary>

<br/>

**1 · Investigation Overview** — live KPIs, artifact category distribution, evidence status breakdown (`confirmed` / `recovered` / `uncertain`), recent cases, and chain-of-custody log.

![GhostBrowser Investigation Overview](docs/screenshots/01-dashboard.png)

**2 · History Reconstruction** — side-by-side separation of `CONFIRMED` surviving records (`urls.id=6`) and `RECOVERED` deleted remnants (`History-wal:frame=10:page=2@offset=0x9fb8`, `wal_frame_carve`, `88%` confidence).

![History Reconstruction](docs/screenshots/02-history-reconstruction.png)

**3 · Evidence Correlation Graph** — interactive React Flow graph connecting surviving/recovered history, cookies, cache, downloads, sessions, and local storage with an artifact provenance inspector.

![Evidence Correlation Graph](docs/screenshots/03-evidence-correlation.png)

</details>

<details open>
<summary><b>🕒 Timeline, Findings, Acquisition & AI</b></summary>

<br/>

**4 · Activity Timeline & Story Mode** — chronological UTC event stream with explicit timestamp precision and evidence-linked narrative chapters.

![Activity Timeline](docs/screenshots/04-activity-timeline.png)

**5 · Evidence Explorer & Audit Log** — acquired working copies, file types, integrity statuses, full SHA-256 hashes, and immutable acquisition logs.

![Evidence Explorer](docs/screenshots/05-evidence-explorer.png)

**6 · Suspicious Activity Findings** — transparent rule-based detections with severity badges, confidence scores, explanations, and supporting artifact IDs.

![Suspicious Activity Findings](docs/screenshots/06-suspicious-activity.png)

**7 · AI Investigation Assistant** — offline, evidence-grounded Q&A citing exact artifact IDs and explicitly reporting limitations.

![AI Investigation Assistant](docs/screenshots/07-ai-assistant.png)

**8 · New Investigation & Synthetic Scenarios** — import authorized local profiles/files or launch labeled synthetic test scenarios in one click.

![New Investigation](docs/screenshots/08-new-investigation.png)

**9 · Forensic Reports** — one-click PDF, JSON, and CSV report exports containing hashes, recovered records, findings, timeline, and limitations disclaimer.

![Forensic Reports](docs/screenshots/09-reports.png)

</details>

---

## 🏗️ Architecture

GhostBrowser separates the desktop shell, forensic frontend, API layer, and modular Python recovery engines for independent testability and strict read-only evidence handling.

```mermaid
flowchart LR
    subgraph Desktop["🖥️ Electron Shell (optional)"]
        EL[Secure IPC · contextIsolation]
    end

    subgraph Client["🎨 frontend · React 18 + Vite"]
        UI[13 Investigation Screens]
        RF[React Flow Graph & Recharts]
        API[Typed REST Client]
        UI --> RF --> API
    end

    subgraph Server["⚙️ backend · FastAPI + Python"]
        RT[REST Routers]
        ACQ[Acquisition & SHA-256]
        PRS[Chrome · Edge · Firefox Parsers]
        REC[SQLite Freelist / WAL Recovery]
        COR[Correlation & Detection Engine]
        REP[PDF / JSON / CSV Reporter]
        RT --> ACQ --> PRS --> REC --> COR --> REP
    end

    subgraph Store["🗄️ Local Evidence Store"]
        DB[(SQLite · ghostbrowser.db)]
        CP[Read-Only Working Copies]
        LG[Audit Logs & Reports]
    end

    EL -. wraps .-> UI
    API -->|HTTP /api| RT
    ACQ --> CP
    RT --> DB
    REP --> LG
```

---

## 🚀 Quick Start

### 1. Generate Synthetic Forensic Test Datasets *(optional)*

```powershell
python backend/scripts/generate_synthetic_evidence.py
```

### 2. Start the FastAPI Backend

```powershell
cd backend
python -m uvicorn app.main:app --reload --port 8000
```

### 3. Start the React Frontend

```powershell
cd frontend
npm install
npm run dev
```

Open **`http://127.0.0.1:5173`**, navigate to **New Investigation**, and either import authorized browser artifacts or click **Chrome: Deleted History + WAL + Remnants** to test the full reconstruction pipeline immediately.

### 4. Optional: Launch Electron Desktop Wrapper

```powershell
cd electron
npm install
npm start
```

### 5. Optional: Enhanced PDF Styling

GhostBrowser includes a pure-Python valid PDF fallback out of the box. Install `reportlab` for richer styled PDF tables and layouts:

```powershell
pip install reportlab
```

---

## 🧪 Synthetic Scenarios & Testing

All test datasets use reserved `.test` / `.example` domains and are explicitly labeled as **synthetic test data**:

| Scenario | Description |
|---|---|
| `deleted_history_chrome` | Chrome profile with suspicious URLs deleted from active `urls`/`visits` tables, leaving surviving remnants in `-wal` frames, cookies, cache, session restore, and local storage. |
| `firefox_profile` | Firefox `places.sqlite` and `cookies.sqlite` with PRTime microsecond timestamps and weak auth-cookie flags. |
| `corrupted_sample` | Truncated/corrupted SQLite file verifying graceful error handling and safe raw URL carving. |

Run the automated test suite:

```powershell
python -m pytest backend/tests/test_forensics.py -v
```

Build-verify the frontend:

```powershell
cd frontend
npm run build
```

---

## ⚖️ Known Limitations & Forensic Integrity

| Area | Status & Limitation |
|---|---|
| **Deleted Record Recovery** | Deleted data cannot always be recovered. If records were overwritten, `VACUUM`ed, securely erased (`secure_delete=ON`), or never persisted, GhostBrowser explicitly reports that no recoverable record was found. |
| **Evidence Status Honesty** | Never equates a cache entry or cookie with a confirmed user visit. Strictly separates `confirmed`, `recovered`, `correlated`, and `uncertain` findings. |
| **Authorized Use Only** | Built strictly for defensive DFIR, incident response, and academic cybersecurity research. Never bypasses OS access controls, encryption, or authentication, and never executes imported files. |
| **AI Assistant** | Operates offline over extracted investigation data by default so sensitive browsing artifacts never leave the machine. |

---

## 🛠️ Troubleshooting

<details>
<summary><b>Frontend can't connect to backend API</b></summary>

Ensure FastAPI is running on port `8000` (`python -m uvicorn app.main:app --reload --port 8000` from `backend/`). The Vite dev server proxies `/api` requests to `http://127.0.0.1:8000`.

</details>

<details>
<summary><b>TypeScript errors referencing parent node_modules/@types on Windows</b></summary>

`frontend/tsconfig.json` already pins `"typeRoots": ["./node_modules/@types"]` so external `@types` folders outside the project are ignored cleanly.

</details>

<details>
<summary><b>Resetting local demo data</b></summary>

Stop the backend and delete `backend/data/ghostbrowser.db*` and `backend/data/evidence_copies/`. The database re-initializes automatically on the next startup.

</details>

---

## 🤝 Contributing

Contributions are welcome!

1. Fork the repository
2. Create a feature branch: `git checkout -b feat/your-idea`
3. Verify tests & build: `python -m pytest backend/tests/test_forensics.py -v` and `cd frontend && npm run build`
4. Open a pull request describing your change and forensic rationale

---

<div align="center">

<sub>Built for authorized digital forensics, incident response, and cybersecurity education.</sub>

<br/>

⭐ **If GhostBrowser helped your investigation or project, consider starring the repo.** ⭐

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:6d28d9,50:1e3a8a,100:0f172a&height=100&section=footer" alt="footer" width="100%"/>

</div>
