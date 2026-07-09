# 🔬 MemForensics

**A Behavior-Based Memory Forensics Framework for Detecting Fileless Malware**

A full-stack web application that ingests RAM dumps, runs Volatility 2 & 3 plugins, correlates behavioral indicators, and surfaces fileless malware via an interactive dashboard.

---

## Architecture

```
┌──────────────────────────────────────────────────────────────┐
│                        Browser (React)                        │
│   Upload → Engine Select → Status Tracker → Dashboard        │
└───────────────────────────┬──────────────────────────────────┘
                            │ HTTP/REST
┌───────────────────────────▼──────────────────────────────────┐
│               FastAPI Backend  (:8000)                        │
│   /upload  /analysis  /analyses  /report  /health            │
└─────────┬──────────────────────────┬────────────────────────-┘
          │ Celery task               │ Motor (async)
┌─────────▼────────────┐   ┌─────────▼──────────┐
│   Redis (broker)      │   │   MongoDB           │
│   + result backend    │   │   (results store)   │
└─────────┬────────────┘   └────────────────────-┘
          │ worker
┌─────────▼──────────────────────────────────────────────────-─┐
│   Celery Worker                                               │
│   ┌──────────┐  ┌──────────┐  ┌──────────────────────────┐  │
│   │ Vol2 Svc │  │ Vol3 Svc │  │   Correlation Engine      │  │
│   │ imageinfo│  │ pslist   │  │   - Encoded PowerShell    │  │
│   │ pslist   │  │ netscan  │  │   - Process Injection     │  │
│   │ netscan  │  │ malfind  │  │   - Parent/Child          │  │
│   │ malfind  │  │ dlllist  │  │   - Network Anomalies     │  │
│   │ ...      │  │ ...      │  │   - DLL Anomalies         │  │
│   └──────────┘  └──────────┘  │   - LOLBin Abuse          │  │
│                                └──────────────────────────┘  │
└──────────────────────────────────────────────────────────────┘
```

---

## Quick Start

```bash
# Clone and launch
git clone <repo>
cd memforensics

# Start all services
docker-compose up --build

# Open dashboard
open http://localhost:3000
```

Services:
| Service  | Port  | Description                  |
|----------|-------|------------------------------|
| Frontend | 3000  | React dashboard (nginx)      |
| Backend  | 8000  | FastAPI REST API + Swagger   |
| MongoDB  | 27017 | Analysis results storage     |
| Redis    | 6379  | Celery broker                |

---

## Features

### Analysis Modes
| Mode    | Description                                        |
|---------|----------------------------------------------------|
| Hybrid  | Vol2 + Vol3 in parallel — maximum coverage         |
| Vol3    | Modern, fast analysis; no profile detection needed |
| Vol2    | Legacy mode; auto-detects profile via imageinfo    |

### Volatility 3 Plugins
- `windows.pslist` — Process list
- `windows.pstree` — Process tree
- `windows.cmdline` — Command lines
- `windows.netscan` — Network connections
- `windows.malfind` — Memory region anomalies
- `windows.dlllist` — Loaded DLLs

### Volatility 2 Plugins
- Profile auto-detection via `imageinfo`
- `pslist`, `pstree`, `cmdline`, `netscan`, `malfind`, `dlllist`

### Detection Rules (Correlation Engine)

| Rule                    | Score | MITRE Technique              |
|-------------------------|-------|------------------------------|
| Encoded PowerShell      | +3    | T1059.001                    |
| Process Injection       | +5    | T1055                        |
| Suspicious Parent-Child | +3    | T1566 / T1059                |
| System Proc Network     | +4    | T1071                        |
| C2 Port Connection      | +4    | T1095                        |
| Script Engine Network   | +4    | T1059.001                    |
| Suspicious DLL Path     | +2    | T1574                        |
| Duplicate System Proc   | +4    | T1036 (Masquerading)         |
| certutil abuse          | +3    | T1140                        |
| mshta remote            | +5    | T1218.005                    |

**Threshold**: Score ≥ 7 → Suspicious | Score ≥ 10 → Malicious

---

## API Reference

```
POST   /api/v1/upload                Upload RAM dump
GET    /api/v1/upload/{file_id}      File metadata
POST   /api/v1/analysis              Start analysis
GET    /api/v1/analysis/{task_id}    Full results
GET    /api/v1/analysis/{task_id}/summary  Lightweight summary
GET    /api/v1/analyses              List all analyses
DELETE /api/v1/analysis/{task_id}    Delete task
GET    /api/v1/report/{task_id}/json Download JSON report
GET    /api/v1/report/{task_id}/html Download HTML report
GET    /api/v1/health                Service health check
```

Swagger UI: http://localhost:8000/docs

---

## Project Structure

```
memforensics/
├── docker-compose.yml
├── .env.example
│
├── backend/
│   ├── Dockerfile
│   ├── Dockerfile.worker
│   ├── requirements.txt
│   └── app/
│       ├── main.py                  FastAPI entry point
│       ├── core/
│       │   ├── config.py            Settings (env vars)
│       │   ├── database.py          MongoDB async client
│       │   └── celery_app.py        Celery factory
│       ├── api/
│       │   ├── uploads.py           Upload endpoints
│       │   ├── analysis.py          Analysis endpoints
│       │   └── reports.py           Report + health endpoints
│       ├── models/
│       │   └── schemas.py           Pydantic models
│       ├── services/
│       │   ├── vol2_service.py      Volatility 2 integration
│       │   ├── vol3_service.py      Volatility 3 integration
│       │   ├── output_parser.py     Normalize plugin output
│       │   ├── correlation_engine.py Malware detection rules
│       │   └── report_service.py   JSON/HTML report generation
│       └── workers/
│           └── analysis_worker.py  Celery task
│
└── frontend/
    ├── Dockerfile
    ├── nginx.conf
    ├── package.json
    ├── vite.config.js
    └── src/
        ├── App.jsx                  Router + nav
        ├── index.css                Global styles
        ├── services/api.js          Axios API client
        ├── hooks/useAnalysisPoller.js  Live polling hook
        └── pages/
            ├── UploadPage.jsx       Upload + engine select
            ├── AnalysesPage.jsx     Task history list
            └── DashboardPage.jsx    Results + charts
```

---

## Configuration

All settings are driven by environment variables (see `.env.example`).
Key settings:

```bash
SUSPICION_THRESHOLD=7          # Score to flag as suspicious
PLUGIN_TIMEOUT=300             # Seconds per plugin
ANALYSIS_TIMEOUT=3600          # Max total analysis time
MAX_UPLOAD_SIZE_MB=4096        # 4 GB RAM dumps
VOL2_PATH=/opt/volatility2/vol.py
VOL3_PATH=/usr/local/bin/vol
```

---

## Report Outputs

After a completed analysis:
- **JSON**: Structured machine-readable report for SIEM ingestion
- **HTML**: Styled human-readable report for analyst review

---

## Notes

- Vol2 requires Python 2 and correct profile; profile is auto-detected via `imageinfo`
- Vol3 requires Python 3 and the `volatility3` pip package
- For production, set `SECRET_KEY` in environment and restrict CORS origins
- Worker concurrency is set to 2 by default; increase for faster parallel analysis
