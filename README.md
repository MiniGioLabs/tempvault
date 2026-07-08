# TempVault 🔐

Self-destructing encrypted secret sharing. Paste text or upload a file, get a link that burns after reading. No accounts, no cloud, no logs.

## Run

```bash
cd tempvault
PYTHONPATH=src .venv/bin/uvicorn tempvault.main:app --host 0.0.0.0 --port 8765
```

## Features

- Text & file secrets with Fernet encryption at rest
- Auto-expiry (5 min → 7 days, or never)
- View-count limits (1 view → unlimited)
- Burn-after-read: content deleted from DB on last view
- Mobile-first dark UI with htmx

## Stack

FastAPI + Jinja2 + htmx + Tailwind CDN + SQLite + cryptography
