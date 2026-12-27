# NEXUS SOC
    pip install -r requirements.txt
    cp .env.example .env
    uvicorn app:app --env-file .env
Open http://127.0.0.1:8000 and upload sample.log. Run tests with `pytest`.

Architecture: static UI -> FastAPI (app.py: parser, Sigma-style matcher, read-only investigator) -> SQLite or Neon Postgres.

Limits: no authentication (keep it on localhost); Sigma subset (one selection; contains/startswith/endswith); thresholds have no time window; no external threat intel.
