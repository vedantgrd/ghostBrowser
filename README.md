# GhostBrowser — Forensic Reconstruction of Deleted Browser Activity

> *"A deleted browsing record is only one missing piece. GhostBrowser looks for the pieces that remain."*

GhostBrowser is a defensive digital forensics workstation built with **FastAPI + SQLite + Python forensic parsers** and a **React + TypeScript + Vite + Tailwind CSS + Recharts + React Flow** desktop-ready interface (with a secure **Electron** wrapper).

## Key Capabilities

- **Read-Only Evidence Acquisition & Chain of Custody:** Never modifies original files. Creates working copies, calculates SHA-256 hashes, verifies SQLite integrity (`PRAGMA quick_check`), and logs every operation in an append-only audit log.
- **Multi-Browser Artifact Parsing:** Google Chrome, Microsoft Edge (WebKit timestamps), and Mozilla Firefox (`places.sqlite` / `cookies.sqlite`, PRTime timestamps), plus cache metadata, session restore tabs, local storage, and download records.
- **Deleted Activity Reconstruction (Core Differentiator):** Inspects SQLite headers (`freelist_count`), freelist pages, B-tree leaf unallocated space, row-ID gaps, WAL (`-wal`) frames, and rollback journals (`-journal`). Explicitly separates `confirmed`, `recovered`, `correlated`, and `uncertain` evidence.
- **Cross-Artifact Evidence Correlation Graph:** Interactive **React Flow** graph linking history (surviving or recovered), cookies, cache, downloads, session tabs, and local storage.
- **Suspicious Activity Detection:** Transparent rule-based detections (watchlist domains, risky download extensions, selective history deletion corroborated by remnants, SQLite deletion indicators, weak auth-cookie flags).
- **Timeline Reconstruction & Story Mode:** Unified UTC chronological timeline with timestamp precision indicators and an evidence-linked narrative summary.
- **Evidence-Grounded AI Assistant:** Offline local evidence query engine that cites artifact IDs and states limitations without fabricating records.
- **Forensic Reports:** Export PDF, JSON, and CSV reports containing SHA-256 hashes, recovered records, findings, timeline, audit trail, and forensic disclaimers.
- **Privacy by Default:** Raw cookie values and authentication tokens are redacted automatically.

## Quick Start

### 1. Generate Synthetic Forensic Test Datasets (Optional Demo)
```powershell
python backend/scripts/generate_synthetic_evidence.py
```

### 2. Run Backend Tests
```powershell
python -m pytest backend/tests/test_forensics.py -v
```

### 3. Start the FastAPI Backend
```powershell
cd backend
python -m uvicorn app.main:app --reload --port 8000
```

### 4. Start the React Frontend
```powershell
cd frontend
npm install
npm run dev
```
Open `http://127.0.0.1:5173`. Click **New Investigation** → **Chrome: Deleted History + WAL + Remnants** to immediately test deleted-history recovery, evidence correlation, timeline reconstruction, AI Q&A, and PDF/JSON/CSV report export.

### 5. Optional: Launch Electron Desktop Shell
```powershell
cd electron
npm install
npm start
```

## Security & Ethical Use Notice
GhostBrowser is intended strictly for **authorized digital forensics, incident response, and academic cybersecurity research**. It does not bypass OS permissions, encryption, or authentication controls, and never executes imported files.
