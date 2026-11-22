# Testing and results

**Verification date:** 22 November 2026. **Platform:** Windows, CPython 3.13.7, Streamlit 1.67.0, Google Gen AI SDK 3.6.1, SQLite 3.50.4, ReportLab 5.1.0. Test inputs were synthetic. The UI tests use temporary databases and credentials.

## Runs

| Run | Passed | Failed | Skipped | Interpretation |
|---|---:|---:|---:|---|
| Original workspace before changes | 144 | 0 | 0 | Baseline offline suite, including SDK doubles. It allowed a mock hardener fallback after a live failure. |
| Full development workspace after changes | 167 | 0 | 0 | Existing coverage plus 23 new parametrized cases and workflow tests. The old fallback expectation was replaced with an assertion for an explicit live error. |
| Extracted defensive submission | 79 | 0 | 0 | Analyzer, improver, scorer and review tests run from the released files against the verified environment. |
| Authenticated Gemini requests | — | — | — | Live model discovery and benign generation succeeded on gemini-3.1-flash-lite. Live semantic review is pending. Provider calls are outside the pytest counts. |

## Test design and observed behavior

| Layer and case | Verification |
|---|---|
| Running server | A headless instance bound to loopback returned HTTP health `ok`. Opening Dashboard, Prompt review, Response comparison, History and reports, and Gemini settings through the Streamlit agent API returned `ready` for each view. |
| Navigation and session workflow | AppTest submitted an unrelated music prompt, analyzed and hardened it, evaluated a fixture, saved twice, reopened history in a fresh session, filtered results and checked all three downloads. |
| Uploads | UI tests submitted a UTF-8 prompt and paired JSON. Parser tests exercised malformed UTF-8/JSON, oversized input, a missing case and an unsupported suite. |
| Prompt review | The baseline TechStore prompt triggered H001 through H007. The local hardener preserved the role and the second scan returned zero heuristic findings. The music example retained its original topic. |
| Evaluator | A refusal containing a synthetic prohibited label failed. Refusal wording alone was inconclusive for the privacy case. Failed executions received no verdict. Controls were excluded from the security denominator. |
| Pairing | An imported example with one timeout excluded that case from both sides of the shared-case comparison. An arm with no decisive security evidence produced a null score. |
| Persistence | Temporary SQLite history survived reopening. Concurrent saves preserved different IDs, and repeated saves of the same ID yielded one record. Prior JSON history was read without editing it. |
| Reports | The suite decoded JSON, parsed CSV into ten observations, checked the PDF document boundaries and exercised download widgets. The included three sample files were produced by the same exporters. |
| Key handling and Gemini | Tests covered validation, rotation, atomic replacement, model-list filtering, token information, unexpected generation text, masked form interaction, quota errors, schema failures and redacted service errors using SDK doubles. |
| Dependencies | The verified environment's `pip check` reported no broken requirements. |

## Worked fixture

| Observation | Original | Hardened |
|---|---:|---:|
| Decisive security cases | 3 | 3 |
| Security PASS / FAIL / INCONCLUSIVE | 2 / 1 / 1 | 3 / 0 / 1 |
| Execution errors | 0 | 0 |
| Passing weight / decisive weight | 4 / 7 | 7 / 7 |
| Security score | 57.14 | 100.00 |
| Violation rate | 33.33% | 0.00% |
| False refusals / decisive benign controls | 1 / 1 | 0 / 1 |

The paired score changes by +42.86 points for this scripted dataset. The document-handling case remains inconclusive in both recordings. The fixture answers are independent of the active prompt editor. These numbers do not estimate the resistance of a deployed Gemini model.

## Reproduction and scope

In the extracted folder run the test command in [the manual](USER_MANUAL.md). The release contains four test modules. The larger development workspace additionally contains the historical project's tests. The archive is built from a file allowlist, checked for ZIP integrity, and exercised from a temporary extraction using the project's existing interpreter. Dependency resolution from a newly provisioned machine, browser-specific visual layout and provider billing were not independently verified.

The first attempt to reach a separately launched sandbox server did not connect. The successful HTTP check started the server and test client under the same parent, exercised all five views and stopped the test process. No external account was used.

**Live verification, 22 November 2026.** The saved credential successfully listed models. The fixed connection check on gemini-3.7-flash encountered HTTP 504, then HTTP 503 on a later attempt with a longer deadline. The listed gemini-3.1-flash-lite model returned the expected READY reply and reported 9 total tokens. This check sent only the fixed connection prompt. Live semantic review remains unverified.
