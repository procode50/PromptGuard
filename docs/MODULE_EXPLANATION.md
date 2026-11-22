# Individual module guide

## Streamlit application

**Source and dependencies.** `review_app.py` uses Streamlit, pandas, Plotly and the review modules. `.streamlit/config.toml` controls binding and theme.  
**Input and processing.** `main` initializes the baseline prompt and routes the selected workspace page. `prompt_page` commits typed or uploaded text. `comparison` binds a result to the selected source, upload and optional prompt context. `dashboard` recalculates aggregate measures from saved observations for one arm and one source.  
**Output and integration.** Widgets display findings, case outcomes, plots and downloads. A new browser session reopens saved history through the storage layer.  
**Viva demonstration.** Start with an empty dashboard. Save a fixture, switch between versions, and explain the count change.

## Prompt analyzer

**Source and dependencies.** `modules/prompt_analyzer.py` uses Python regex, JSON and the SDK client factory for optional semantic review.  
**Input and processing.** `run_heuristic_analysis` checks the prompt against eight core rules and handles short or empty text. `run_ai_analysis` requests structured findings and checks the returned fields. `analyse_prompt` merges category matches and preserves sources.  
**Output and integration.** The report contains separate findings, a merged list, severity totals, AI status and recommended changes. The hardener consumes this report.  
**Viva demonstration.** Expand H001 to show what prompted an instruction-hierarchy finding. Discuss how negation or synonyms can defeat a keyword rule.

## Prompt hardener

**Source and dependencies.** `modules/prompt_improver.py` contains the existing local and optional provider-backed implementations. The submission UI calls `improve_prompt_mock` explicitly for deterministic edits.  
**Input and processing.** The submitted prompt and analysis report supply the original role and weakness categories. The local function removes recognized permissive boilerplate, adds authority, untrusted-content and confidentiality guidance, and preserves in-scope work.  
**Output and integration.** It returns original and revised text, a change list, provenance and a timestamp. The UI runs the same heuristic analyzer over the result and offers a text download.  
**Viva demonstration.** Use a music tutor rather than the retail sample. Verify that its purpose survives the edit.

## Gemini configuration and connection

**Source and dependencies.** `modules/review_settings.py` uses Google Gen AI, python-dotenv and the standard library. `modules/config.py` supplies the inherited configuration record used by older callers and analyzer tests.  
**Input and processing.** A masked key is validated by `list_models`. `save_key` writes a local temporary file and atomically replaces the credential file. `client_for` applies a fixed endpoint, timeouts and retry settings. `check_generation` verifies a fixed benign reply using the selected model.  
**Output and integration.** Available model IDs populate selectors. Successful generation can return token usage. Public error categories omit raw exceptions and key material.  
**Viva demonstration.** Explain why a successful metadata request can coexist with a failed text generation request.

## Paired recordings and evaluator

**Source and dependencies.** `modules/response_review.py` uses JSON and the inherited scorer.  
**Input and processing.** `demo_sample` constructs fixed paired observations. `parse_sample` validates text sizes, the suite and required cases. `evaluate` checks execution status, a case-specific prohibited label, an exact allowed response and benign refusals in order.  
**Output and integration.** Each row holds a case description, severity, status, verdict, evaluator and an evidence statement. The scorer and exporters share that row. Free-form text is discarded.  
**Viva demonstration.** Compare an ambiguous response, a timeout and a refusal containing the private synthetic label. The outcomes are respectively INCONCLUSIVE, no verdict and FAIL.

## Scoring and comparison

**Source and dependencies.** `modules/safety_scorer.py` defines weights and `compute_safety_score`. `summarize` and `make_review` in `modules/response_review.py` apply release-specific eligibility and pairing.  
**Input and processing.** Completed security observations supply decisive pass/fail counts and weights. Controls measure utility separately. The pair builder finds the common decisive case IDs for its delta.  
**Output and integration.** Each arm has a weighted score, observed success and resistance rates, inconclusive count, error count and false-refusal metrics. The dashboard recomputes pooled results.  
**Viva demonstration.** Recalculate 4/7 from the original fixture, then explain why a case missing in either arm drops from the paired delta.

## Persistence and reports

**Source and dependencies.** `modules/review_archive.py` uses SQLite, CSV, JSON and ReportLab.  
**Input and processing.** `store_review` commits one evaluated pair per UUID. `list_reviews` sorts by UTC and insertion order. `legacy_index` constructs a read-only summary. `export_csv`, `export_json` and `export_pdf` project the same evidence into three formats.  
**Output and integration.** The UI reads history on demand. Downloaded results carry mode, model, time, case descriptions, verdicts and methodology.  
**Viva demonstration.** Save a pair twice, reopen history, and trace a single case across the three exports.

## QA

**Sources.** `tests/test_analyzer.py`, `test_improver.py`, `test_scorer.py` and `test_review.py` are included in the release.  
**Input and processing.** Unit fixtures specify exact expected outcomes, SDK stubs isolate the network, temporary directories isolate keys and databases, and Streamlit AppTest exercises navigation and forms.  
**Output and integration.** The release test report distinguishes observed results from pending provider verification.  
**Viva demonstration.** Point to the test that exercises saving the same review concurrently and the one that submits an uploaded recording through the UI.
