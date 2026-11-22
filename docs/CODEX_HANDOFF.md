# PromptGuard release handoff

**Owner:** NeuralForge · **Problem:** C23 · **Release date:** 22 November 2026

Start the review edition with `python -m streamlit run review_app.py` using the project virtual environment. Installation from a fresh extraction is documented in [the user manual](USER_MANUAL.md). The inherited `app.py` remains in the development workspace. The submission uses a separate entry point to preserve earlier work and isolate the review credential and evaluation history.

## Delivery and verification

The release reuses the existing analyzer, hardener, score weights, sample prompt and their tests. It adds local settings, fixed paired recording contracts, reviewed-result persistence and downloadable reports. It includes a read-only index for the old JSON history. The academic report and supporting guides describe the defensive edition. Historical phase-completion statements in the working tree refer to earlier sessions.

The fixture runs without network access. Authenticated model listing and benign generation succeeded on gemini-3.1-flash-lite. Live semantic review remains unverified. See [testing and results](TESTING_AND_RESULTS.md) for the tested branches and [the team matrix](TEAM_CONTRIBUTIONS.md) for proposed student ownership.

## Continuing the project

1. To change the evidence rubric, version the suite in `response_review.py`, supply a migration or version-specific reader and keep earlier saved verdicts interpretable.
2. To revise prompt checks, update the rule definition and its positive/negative tests. Verify wording with an unrelated domain and inspect the same input before and after hardening.
3. To validate a real account, use the local masked form, list models, run the benign connection check, then request a semantic review of a non-sensitive sample. Record model, UTC time and observed status in the testing report. Quota, permission and parsing failures must retain a failed live status.
4. For a classroom presentation, use the sample PDF and reproduce its calculation in the app. Explain the demonstration provenance before showing the score.

The pre-edit copies of changed pre-existing files are in the workspace's ignored `.backup-before-review/` directory. Review credentials, raw responses and user history are outside the submission.
