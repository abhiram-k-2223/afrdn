# Jatayu - Autonomous Fraud Detection and Response Network

Jatayu is a FastAPI-based fraud detection platform that processes uploaded CSV transaction batches through a 5-agent pipeline and serves a modern dashboard from static frontend files.

## Features

- CSV upload and asynchronous processing (`/upload`)
- Real-time processing status via WebSocket (`/ws/{task_id}`)
- Persisted task/results/audit storage in SQLite (`jatayu.db`)
- Fraud summary metrics, exception queue, and graph-ready data APIs
- Agent orchestration pipeline (Transaction Monitoring -> Pattern Detection -> Risk Assessment -> Alert & Block -> Compliance Logging)
- Static dashboard UI served directly by FastAPI

## Tech Stack

- Backend: FastAPI, pandas, SQLite
- Frontend: HTML/CSS/Vanilla JavaScript (served from `static/`)
- Pipeline: Python agent modules in `agents/`

## Project Structure

```text
jatayu/
|-- main.py                  # FastAPI app + upload/ws/results/summary APIs
|-- database.py              # SQLite persistence helpers
|-- agents/                  # 5-agent fraud pipeline and orchestrator
|-- static/
|   |-- index.html           # Dashboard UI
|   |-- css/styles.css
|   `-- js/                  # api.js, nav.js, charts.js, graph.js, main.js
|-- run_demo.py              # CLI demo for synthetic transaction stream
|-- requirements.txt
`-- jatayu.db                # Local SQLite DB (auto-created/updated)
```

## Setup

1. Create and activate a virtual environment:

```bash
python -m venv .venv
source .venv/bin/activate
```

2. Install dependencies:

```bash
pip install -r requirements.txt
```

## Run the App

Start the FastAPI server:

```bash
uvicorn main:app --reload

```

The app will be available at:

- Dashboard: [http://localhost:8000/](http://localhost:8000/)
- OpenAPI docs: [http://localhost:8000/docs](http://localhost:8000/docs)

## API Endpoints

- `POST /upload` - Upload CSV and start background processing
- `WS /ws/{task_id}` - Receive real-time progress events
- `GET /results/{task_id}` - Fetch processed transaction-level results
- `GET /summary/{task_id}` - Fetch aggregate metrics, exceptions, graph data
- `GET /audit` - View audit records (optionally filtered by task)
- `GET /tasks` - List uploaded/processed tasks

## CSV Notes

- The API accepts `.csv` files only.
- Empty uploads are rejected.
- Processing currently reads up to the first 500 rows for responsiveness.
- If the full orchestrator cannot load, the system falls back to a mock result generator so the app remains usable.

## Optional: Run Agent Pipeline Demo

You can test the 5-agent orchestration directly in the interface with the Qwen_csv_20260317_1cadcof0r.csv as input to the system 

## Development Notes

- Database path is defined in `database.py` as `jatayu.db` in the project root.
- Frontend assets are served from `static/` by `main.py`.
- CORS is currently open (`allow_origins=["*"]`) for local prototyping.

