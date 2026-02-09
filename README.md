# ScamCheck (local MVP)

Single-service FastAPI app that serves a minimal UI and an email classification API.

## Requirements

- Windows
- Python 3.10+ (3.11 recommended)

## Setup

Open **Command Prompt** (or PowerShell) and run:

```bat
cd /d C:\Users\heinh\projects\scamcheck
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

## Run

```bat
cd /d C:\Users\heinh\projects\scamcheck
.venv\Scripts\activate
uvicorn main:app --host 127.0.0.1 --port 8000
```

Open the UI:

- http://127.0.0.1:8000/ui

## Test (acceptance tests)

### 1) Health

```bat
curl http://127.0.0.1:8000/health
```

Expected:

```json
{"status":"ok"}
```

### 2) UI loads

Open:

- http://127.0.0.1:8000/ui

### 3) POST test

```bat
curl -X POST http://127.0.0.1:8000/api/check-email -H "Content-Type: application/json" -d "{\"email_text\":\"URGENT! Verify your account now or it will be locked. Click http://bad-domain.example/login\"}"
```

Expected:
- `label` is `spam` or `suspicious`
- `score` >= 60
- `reasons` is non-empty
