# Starter — Vulnerable Bookstore

⚠️ This app was built with **intentional vulnerabilities** for a scan-and-fix exercise.
All planted issues have now been remediated or mitigated (see `writeup.md`), but treat
it as teaching code: don't deploy it.

## Setup
```bash
pip install -r requirements.txt
pytest                      # 3 tests should pass
uvicorn main:app --reload   # http://localhost:8000  (docs at /docs)
```

## Configuration
Copy `.env.example` and set `BOOKSTORE_API_KEY`, `BOOKSTORE_ADMIN_TOKEN` and
`ALLOWED_ORIGINS` (comma-separated, default `http://localhost:8000`) in your environment.

## Scan
```bash
semgrep scan --config auto --config .semgrep/   # community rules + custom rules
pip-audit -r requirements.txt                   # dependency CVEs (OSV)
```
`.semgrep/custom-rules.yml` adds rules for the hardcoded secret, the `innerHTML` XSS sink
and the vulnerable `requests` pin, which the free community ruleset doesn't flag here.
Scan output before and after the fixes is in `evidence/`.

## Endpoints
- `GET /books?q=...`, `GET /books/{id}`
- `POST /reviews` `{ "book_id": 1, "text": ... }`, `GET /reviews/{id}`
- `POST /summarize-review` `{ "text": ... }` — needs Ollama running (`llama3.1:8b`) for
  the prompt-injection exercise

## Files
- `main.py` — the vulnerable app (planted-issue list in the header)
- `static/index.html` — frontend with an XSS sink
- `test_main.py` — original pytest suite (non-LLM paths)
- `test_security.py` — regression tests for each fix (LLM calls are faked)
- `evidence/` — Semgrep and pip-audit output, and prompt-injection runs before and after
- `writeup.md` — assignment writeup
