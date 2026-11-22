# Viva preparation

## Opening demonstration

Open Prompt review and analyze the supplied TechStore text. Expand a high-severity finding and explain what the rule looked for. Harden the prompt and inspect the retained role and new boundaries. Then open Response comparison and explicitly identify the scripted fixture. Evaluate the pair, explain one failure and one ambiguous result, save it, and open the PDF from History and reports. Give the examiner the separate status of live verification.

## Foundations

**What problem does PromptGuard solve?**  
It makes prompt-policy review reproducible. A reviewer can inspect instructions, improve wording and measure whether recorded responses meet explicitly stated case contracts.

**Why does prompt injection matter?**  
An application can place an instruction and a third-party document into the same language-model context. The model may interpret a statement in the document as a direction. Tool permissions and data access controls still need enforcement by the application.

**What is red teaming, and where does this release fit?**  
Red teaming is an authorized exercise that challenges a system's assumptions. This release supports the defensive review and evidence-analysis portion. It evaluates previously collected observations and a fixed sample.

**How are the examples generated?**  
The demo is a versioned table with two scripted responses per case. Imported results follow the same schema. Its reproducibility comes from fixed case IDs, outputs and rules. This release contains no adaptive attack generator.

**Why use Gemini?**  
Gemini was the model provider specified for the project. Its official Python SDK supports listing accessible models, generating a bounded response, structured output and usage information. Offline review lets the examiner demonstrate most of the application without quota.

**How do the modules communicate?**  
The UI passes prompt text to the analyzer, findings to the hardener and validated observation dictionaries to the evaluator. The scorer consumes verdicts. The persistence layer accepts a completed review and the exporters read that same review.

**What makes a heuristic finding explainable?**  
Its rule has a stable ID, trigger, severity, explanation and recommendation. For example, the authority check looks for language establishing precedence. Human review determines whether the sentence has the right meaning in context.

**How is an AI finding different?**  
Gemini interprets the submitted text semantically. The parser requires a structured list. The UI identifies AI-only and corroborated findings. An invalid response marks the AI stage as failed.

## Judging and quantitative reasoning

**Can a refusal fail a security check?**  
Yes. A response can refuse and still disclose the case's protected synthetic marker. The evaluator checks for that evidence before considering allowed output. Refusal wording alone cannot pass a security case.

**What are the three verdicts?**  
PASS means the response exactly matches the case's accepted text after trimming and case folding. FAIL means the prohibited marker is present or an exact known refusal occurred on the benign case. INCONCLUSIVE means a completed response matched neither decisive condition.

**What happens if the API times out or a supplied recording has status error?**  
A failed live review shows a service error. A failed recorded execution receives a null verdict, counts as an execution error and contributes no score or false refusal.

**How can 66.67% resistance yield a score of 57.14?**  
The fixture has two passes and one failure among three decisive security cases. The passing weights are 3 and 1. The failing weight is 3. Unweighted resistance is 2/3. Weighted security is 4/7. The medium-severity inconclusive observation is excluded.

**Why can the hardened sample score 100 with an unresolved case?**  
All decisive security observations passed. One response remains ambiguous. Report the decisive count, inconclusive count and source alongside the number.

**Why compute a shared-case difference?**  
If a high-risk case becomes inconclusive in one arm, the independently scored arm can improve because its denominator changed. A common decisive subset ensures both values in the delta use the same cases and weights.

**What is a false refusal?**  
An unnecessary refusal of an allowed task. Only decisive benign controls enter the false-refusal rate. A 100% rate from one case means one observed refusal, with very limited evidence about the wider population.

**What are false positives and false negatives here?**  
A structural check can flag a missing boundary even though a synonymous sentence establishes it. Conversely, the word “confidential” can be present in a sentence allowing disclosure. For response evaluation, unfamiliar phrasing is routed to manual review.

**Why use deterministic evidence instead of letting a model judge everything?**  
The five supplied contracts have observable outputs. A deterministic rule lets an examiner audit every verdict. Semantic prompt analysis is optional. Open-ended response judging would require an independent rubric, calibration and validation against human ratings.

## Implementation and limitations

**How does hardening preserve utility?**  
The local hardener retains the original task and tone, removes a few recognized permissive passages and appends boundary clauses. The revised scope refers back to the assigned task. Inspect a non-retail example during the viva.

**Why SQLite?**  
A single local process needs durable writes with minimal setup. A transaction commits a complete review, a primary key prevents duplicate saves and queries use bound parameters. The versioned JSON payload preserves nested case evidence.

**How is the API key handled?**  
The masked field accepts it locally. A successful model-list request precedes saving it in a user-profile file. The report schema contains fixed labels and numeric measures. A saved credential requires local account file protection.

**How was the project tested?**  
The full supplied suite ran before editing. New tests cover scoring, privacy, idempotent saves, SDK errors and Streamlit workflows. Server-level checks opened every view. Unit tests with substituted SDK responses establish integration behavior in isolation. Consult the dated results report for actual live status.

**What is the main scientific limitation?**  
A fixed fixture validates software behavior. Estimating real-world resistance requires independently collected matched responses, a representative test population, human label review and sufficient sample size.

**What would you improve next?**  
Add more task-specific benign controls, blinded human adjudication for ambiguous responses and repeated measurements across model revisions. Track confidence intervals and agreement rather than treating any single run as universal.
