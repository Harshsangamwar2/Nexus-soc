# NEXUS SOC handoff (27 Dec 2026)
Upload this file (or the repo zip) in a new chat to continue.

Goal: working defensive SOC platform: log upload, Sigma detection, MITRE mapping, AI investigation agent (read-only tools), incidents, threat intel, evaluation. Strict black-and-white cyber-lab UI, dense HUD like the reference video. Backend FastAPI + Neon; GitHub, then Vercel.
Rules: no fake data or placeholder buttons, no AI shell access, human approval for disruptive actions, no secrets in Git.

Done: core flow in app.py; one end-to-end test passes on SQLite.
Not verified: Neon, LLM call, UI in a browser, Vercel.
Next: push to GitHub; add login before any public access; set DATABASE_URL on Vercel; tool-using agent; threat intel; full Sigma; richer UI.
