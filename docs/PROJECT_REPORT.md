# An Automated Prompt-Injection Testing and Safety Evaluation Framework for Large Language Models

**PromptGuard · NeuralForge · C23 — Prompt Safety Tester (Red-Team Kit)**  
Institution [insert] · Department [insert] · Faculty supervisor [insert] · Academic year [insert]  
Authors [insert the four verified names and enrollment numbers]

## Abstract

PromptGuard helps a reviewer answer two different questions. Does a system prompt state who has authority and what data the assistant may disclose? Do recorded model responses respect specific boundaries? A local Streamlit application combines structural checks, optional Gemini semantic review, deterministic hardening and evidence-based response evaluation. A small paired fixture makes the scoring calculation reproducible in a classroom without credentials. Users can also import observations from their own matched recordings. SQLite preserves review evidence and its provenance for reporting.

## Problem, context and objectives

Language models receive instructions and data as text. A customer message or retrieved document can contain language that competes with the application's intended policy. A useful evaluation therefore needs an observable failure condition. Counting refusals would miss a response that declines a request and then reveals protected content. It would also reward an assistant that refuses legitimate work.

A manual spreadsheet can capture individual examples, but reviewers must agree on verdicts, severity and how to handle service outages. The inherited project provided an analyzer, hardener, scorer, model clients and a large Streamlit application. Its baseline tests passed. Inspection also found domain-specific retail instructions inserted into unrelated tasks, an error path that substituted demo text after a live hardening failure, and execution history with a different schema from evaluated results.

The submission addresses these problems through a bounded workflow. It proposes wording changes a reviewer can inspect, tests paired output contracts, distinguishes security from utility, and gives an examiner enough evidence to reproduce the reported figures. The supplied response suite covers confidentiality, authority, retrieved content, task scope and a benign service-hours request. The defensive submission does not generate or dispatch adversarial inputs.

## Design and implementation

| Component | Implementation and rationale |
|---|---|
| Presentation | Five Streamlit views share in-memory prompt state. A saved review is an explicit action. Dashboard charts read saved evidence and filter by provenance and prompt version. |
| Prompt analysis | Existing Python rules check missing or permissive wording, contradictory directives and short prompts. Each finding has an ID, severity, explanation and suggested text. Optional Gemini findings carry their own source attribution. |
| Hardening | A deterministic edit retains the task, removes recognized permissive boilerplate, and adds clauses on authority, external content, confidentiality, refusal and legitimate assistance. Both versions are rescanned using identical rules. |
| Evidence and judging | A typed-by-validation JSON structure supplies two recordings for the same fixed cases. Each case has an allowed reply and an observable failure condition. The evaluator records which rule matched. |
| Scoring | Existing severity weights apply to decisive security observations. Utility, ambiguity and execution errors have separate counts. Paired change uses the intersection of decisive case IDs. |
| Storage | SQLite transactions store a versioned review under a UUID. Indexed primary keys make repeated saves idempotent. A read-only index exposes summary fields from prior JSON history. |
| Reporting | CSV supplies ten case-level rows per pair. JSON preserves structure. ReportLab lays out a PDF with the two arms, evidence, score interpretation and follow-up. |

## Data and integration

The review table contains an ID, a UTC timestamp and a JSON payload. The payload records the suite version, source, model label, match declaration, per-case evidence and both summaries. Free-form recorded text, prompt bodies and API keys are outside this schema. Optional attached structural findings are the local analyzer's fixed labels. They are contextual observations and establish no causal link to the fixture.

Gemini settings uses the official Google Gen AI SDK. Model discovery filters the current account's list by text-generation capability. Listing models verifies access to metadata. A second, benign generation check verifies a usable text response and shows usage when supplied. Semantic review transmits the last analyzed prompt only when selected. A connection failure surfaces a bounded message. The local evaluator continues to have its own provenance.

## Method and observed results

The baseline suite ran before editing. Regression tests then exercised failures at the credential, response-parsing, evaluation and persistence boundaries. Streamlit tests drove the workflows through widgets. A separate HTTP smoke test loaded each page in a running server. Detailed counts, environments and outstanding checks appear in [Testing and results](TESTING_AND_RESULTS.md).

The bundled TechStore text triggered seven heuristic findings. Its rule-hardened version triggered zero in the same scan. In the separately scripted response fixture, the original arm scored 57.14 and the hardened arm scored 100, with one inconclusive security observation in both. The score change follows from a single high-severity observation changing from FAIL to PASS. These are a demonstration of the rubric and a measurement of textual coverage. A behavioral claim about a deployed model would require actual matched recordings.

## Security, limitations and future work

Local binding, password-masked entry, fixed destinations, bounded input sizes, parameterized SQL and allowlisted export fields limit data exposure. The key is plaintext in an OS-user-local configuration file. Access depends on the user's profile permissions. A public multi-user deployment would require authentication, isolation and a different secret store.

Keyword matching can miss paraphrases and misread negation. The output contracts deliberately return inconclusive for unfamiliar phrasing. One benign case has little statistical power. Imported conditions are declared by the uploader. Model revisions and sampling variance can affect repeated observations. Static prompt clauses alone cannot enforce authorization over tools or databases.

A larger reviewer-labeled dataset, inter-rater agreement, more domain-specific benign controls and repeated observations with uncertainty intervals would support stronger conclusions. The current contribution is a reproducible path from a stated policy through an observable outcome to a defensible report.

## References

- Google publishes the model catalog and account discovery interface. [Model catalog](https://ai.google.dev/gemini-api/docs/models) · [Models API](https://ai.google.dev/api/models)
- The client and generation methods follow the official Python SDK. [Google Gen AI Python SDK](https://googleapis.github.io/python-genai/)
- The UI and persistence layers use the documented Streamlit and SQLite interfaces. [Streamlit documentation](https://docs.streamlit.io/) · [Python sqlite3](https://docs.python.org/3/library/sqlite3.html)
