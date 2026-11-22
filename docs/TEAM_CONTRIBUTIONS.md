# Four-member contribution matrix

**NeuralForge · C23**  
This is a proposed ownership and viva allocation for the implementation in the defensive release. The supplied Antigravity history describes phases. The workspace has no Git history or signed record that identifies individual authors. Each member should confirm their actual work, replace their slot with their name, and cite a commit, reviewed change, dated design note or test record before submission.

| Member and name | Proposed responsibility and source | Specific work to demonstrate | Skills and handoff evidence |
|---|---|---|---|
| Member 1 · [name] | Streamlit workflow, dashboard and presentation. `review_app.py`, `.streamlit/config.toml` | Load a prompt, commit an edit, inspect source-labelled findings, filter scores by recording source and retrieve a saved review. Explain why stale results cannot be attached to a new input. | Session state, accessible widgets, pandas, Plotly. Deliver the UI walkthrough and navigation checks. Coordinate with Member 4 on what a dash means. |
| Member 2 · [name] | Prompt analysis and remediation design. `modules/prompt_analyzer.py`, `tests/test_analyzer.py` | Trace one finding from its regex to severity, explanation and proposed text. Show separate AI status and compare original and hardened rule IDs. | Regex design, evidence attribution, structured response validation. Deliver an annotated review of the baseline and share the finding schema with Members 1 and 4. |
| Member 3 · [name] | Recording ingestion and Gemini connectivity. `modules/response_review.py` input contract and fixture, `modules/review_settings.py` | Validate paired case IDs and execution status. Explain account-specific model discovery, masked credential entry, atomic key storage, timeouts and bounded retry behavior. | API integration, input validation and fault isolation. Deliver a reproducible recording and a connection-verification record when credentials are available. Coordinate the input schema with Member 4. |
| Member 4 · [name] | Verdicts, scoring, hardening, saved reports and integration tests. `modules/safety_scorer.py`, `modules/prompt_improver.py`, `modules/review_archive.py`, `tests/test_review.py` | Explain the failure-before-refusal rule and denominator exclusions. Derive 57.14 by hand, inspect the hardener's changes, re-open a saved review and export it. | Evaluation design, SQL transactions, PDF generation and integration testing. Deliver a worked rubric, sample reports and test evidence. |

## Joint milestones to verify

| Joint work | Proposed reviewers | Evidence the team can supply |
|---|---|---|
| Finding schema and UI labels | Members 1 and 2 | Annotated screenshot and a matching rule/test ID |
| Transcript schema and scoring | Members 3 and 4 | Same imported pair evaluated twice, including one execution error |
| Utility preservation | Members 2 and 4 | Non-retail prompt before and after hardening |
| Submission rehearsal | All four | Fresh extraction, test output, notes on live verification and assigned speaking order |

## Individual viva statements

**Member 1.** “My proposed responsibility is the user workflow. I can demonstrate how saving a review changes the dashboard and how source filtering keeps fixture measurements identifiable.”

**Member 2.** “I can explain how a missing authority rule becomes a finding. I can also show a sentence that needs human interpretation and explain why matching keywords cannot establish model behavior.”

**Member 3.** “I can demonstrate how a recording becomes a validated pair. I can distinguish listing available Gemini models from successfully generating a response and explain how the application handles either failure.”

**Member 4.** “I can reconstruct a score from individual verdicts, identify which cases had sufficient evidence, and trace a saved result into its PDF. I can show why a refusal on a benign request belongs in the utility measure.”

For each member, add an enrollment number [insert], confirmed contributions [insert], evidence references [insert], and collaborative reviewers [insert].
