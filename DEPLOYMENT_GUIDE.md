# AROHI — Local & Container Deployment Guide

## 1. Local MacBook Air (M1) Setup in VS Code
```bash
cd zaalima-zt-idp
python3 -m venv venv
source venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
cp .env.example .env
python run.py
```

## 2. Redis Optional Mode
- Leave `REDIS_URL=` empty in `.env` for zero-dependency local mode (`sqlite+in-memory-bloom`).
- To enable Redis locally: `brew install redis && brew services start redis`, then set `REDIS_URL=redis://127.0.0.1:6379/0`.
- If Redis goes offline, ZAALIMA logs the error and fails safely to authoritative SQLite revocation checks.

## 3. Browser WebAuthn (TouchID) Notes
- Chrome, Safari, and Edge allow WebAuthn (`navigator.credentials`) on `http://localhost:8000` (secure context).
- If accessing via `http://127.0.0.1:8000` or without biometric hardware, the UI gracefully falls back to a clearly labeled local development binding.

## 4. Troubleshooting
- **Port 8000 in use:** Run `PORT=8001 python run.py`.
- **SQLite reset:** Delete `data/zaalima_idp.db` and restart `python run.py`; the schema and Genesis block re-initialize automatically.

## 5. Optional Docker Compose (Traefik + Redis + IdP)
```bash
docker compose up --build
```
