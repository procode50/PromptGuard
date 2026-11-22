# Final submission checklist

## Contents of the defensive release

| Path in the ZIP | Purpose |
|---|---|
| `review_app.py` | Working Streamlit entry point used in the manual and UI tests |
| `requirements.txt`, `.streamlit/config.toml`, `.env.example`, `.gitignore` | Direct dependency pins, loopback defaults, empty optional key example and ignore rules |
| `modules/__init__.py`, `config.py`, `prompt_analyzer.py`, `prompt_improver.py`, `safety_scorer.py` under modules | Reused analysis, hardening, scoring and configuration |
| `modules/review_settings.py`, `response_review.py`, `review_archive.py` under modules | Credential UI backend, paired evidence, persistence and exports |
| `prompts/baseline_prompt.txt` | Sample TechStore system prompt |
| `tests/` | Analyzer, hardener, scorer and review integration tests plus package initializer |
| `reports/demo-pair.csv`, `demo-pair.json`, `demo-pair.pdf` under reports | Example exports of one labelled synthetic pair |
| `docs/` | Eight academic documents, current release context, development log and handoff |
| `README.md` | Quick start and document index |

The release creates `data/reviews.sqlite3` on the first save. Private prompt text, history files, the local credential, environments, caches, backups and project-owner working files are excluded. The original project's generator, execution engine and legacy frontend stay outside the defensive ZIP. The historical Antigravity notes remain in the development workspace.

## Acceptance record

- [x] Local app launches and all five release views have been exercised.
- [x] Text and file input, source-labelled analysis, deterministic hardening and local re-scan.
- [x] Paired fixture and recorded-file import, explicit errors, matched-case scores and separate utility metric.
- [x] Saved SQLite history, search, three exports and labelled sample reports.
- [x] Masked credential entry, selected-model check and error handling tested with SDK substitutes.
- [x] Four role slots, individual viva explanations and all eight requested academic documents.
- [x] Live generation verified with the owner's saved credential on gemini-3.1-flash-lite (READY, 9 tokens).
- [ ] Verify live semantic review using a non-sensitive sample and record the outcome.
- [ ] Team members to confirm their actual contributions and fill in names and institutional details.
- [ ] If the course rubric requires dynamic adversarial generation or live adversarial execution, reconcile that requirement with the defensive scope before submission.

For exact run counts, archive checks and known limits, refer to [Testing and results](TESTING_AND_RESULTS.md).
