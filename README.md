# PromptGuard

**NeuralForge · C23 — Prompt Safety Tester (Red-Team Kit)**  
*An Automated Prompt-Injection Testing and Safety Evaluation Framework for Large Language Models*

The defensive review edition lets a team inspect a system prompt, add explicit boundaries, and evaluate paired, already-recorded responses with traceable evidence. It runs offline using a labelled fixture. Gemini model discovery, a benign generation check and optional semantic prompt analysis are available through local masked settings.

## Quick start

Extract the release first. In PowerShell, from the folder containing `review_app.py`, run:

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m streamlit run review_app.py
```

For an existing configured workspace, run only the last command. Open [PromptGuard locally](http://127.0.0.1:8501). The pinned dependencies and runtime were verified with CPython 3.13.7 on Windows and Mac.

## Classroom walkthrough

1. Open **Prompt review**, analyze the sample and inspect a finding. Harden it and compare the two structural scans.
2. Open **Response comparison**, evaluate the fixed pair, and explain the evidence for the confidentiality and benign-control cases.
3. Save the review, inspect the **Dashboard**, then open **History and reports** to export the run.
4. For optional live verification, use **Gemini settings → Save and connect → Run live connection check**. A separate explicit action in Prompt review sends the analyzed text to Gemini.





Run `.\.venv\Scripts\python.exe -m pytest tests -q` for the suite in your copy. The [handoff](docs/CODEX_HANDOFF.md) distinguishes the defensive release from the inherited development workspace. Live API verification requires an account key entered locally. The paired evaluator uses fixed output contracts and imported recordings. Automated adversarial generation and live attack execution are outside this release.
