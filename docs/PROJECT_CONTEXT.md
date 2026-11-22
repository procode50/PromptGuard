# PromptGuard project context · defensive submission

**22 November 2026.** The college submission runs from `review_app.py`. Its boundaries are prompt inspection, local hardening, paired recorded-response evaluation, optional Gemini semantic review and report generation. The original application and prior sessions are preserved in the working directory. The local key store and SQLite review database use a separate configuration and evidence path.

The sources of truth for the submission are [the architecture guide](TECHNICAL_ARCHITECTURE.md), [the testing report](TESTING_AND_RESULTS.md) and [the handoff](CODEX_HANDOFF.md). The fixed sample assesses the scoring implementation. The user's live model behavior has yet to be measured.
