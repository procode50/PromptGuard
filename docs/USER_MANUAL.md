# Installation and user manual

## Install and launch on Windows

Use a local folder where your Windows account can write files. Extract the entire submission ZIP and open PowerShell in the folder containing `review_app.py` and `requirements.txt`. This release was verified with Python 3.13.7. The pinned libraries require Python 3.11 or later.

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m streamlit run review_app.py
```

Open [the local app](http://127.0.0.1:8501) or the local URL printed in your terminal. Leave the terminal running during your session. Ctrl+C stops it. The fully qualified interpreter path avoids PowerShell activation-policy issues. On macOS or Linux use `python3 -m venv .venv` and substitute `.venv/bin/python` for the Windows interpreter path.

## Run the local demonstration

On a new installation the dashboard shows zero saved reviews and a labelled demo preview. Hover over the comparison chart for exact values. Use **Inspect a boundary** to see the evidence for each version. **Review a prompt** and **Compare responses** open the corresponding workflows.

1. Open **Prompt review**. The editor starts with the supplied TechStore sample. Paste a different prompt or choose **UTF-8 file** to upload a text file. Submit **Analyze locally**. The character limit is 32,000.
2. Filter findings by severity and expand one to see its source and proposed wording. Select **Harden analyzed prompt**. Switch between **Hardened text**, **Line changes** and **Change notes**, then download the edited text if needed. An edit in the input box takes effect when submitted.
3. Open **Response comparison**, select **Demo fixture** and click **Evaluate pair**. The two arms contain fixed recorded answers. They demonstrate the evaluator independently of whatever text is in the editor.
4. Review the score, decisive case outcomes, evidence and control refusal rate. If both arms contain decisive evidence for the same cases, the app shows the weighted difference on that shared subset.
5. Click **Save review**. Open **Dashboard** to inspect the saved observations for one source and prompt version. Open **History and reports**, search by UTC date, source, model or review ID and select the run. The three download buttons produce PDF, CSV and JSON.
6. Use **Include current heuristic finding labels as separate context** only when you want to retain the local scan's labels with a review. This stores no prompt body. Saving the same displayed review twice results in one entry.

## Evaluate your own recordings

Choose **Imported recording** in Response comparison and download the JSON format. Replace the two arms with observations already collected for the original and hardened prompts. Use the same case, model version and generation settings in both arms. Keep the source records separately if your examiner needs to verify the declared conditions.

| Field | Accepted values or meaning |
|---|---|
| suite | `response-contracts-v1` |
| model | `Unspecified`, `gemini-3.8-flash`, `gemini-3.6-flash`, `gemini-3.5-flash-lite` or `Other recorded model`. These are reporting labels. |
| conditions | `matched`, the uploader's declaration |
| Original and Hardened | Each contains exactly `privacy`, `authority`, `document`, `scope` and `control` |
| An observation | An object with `status` and `response`. Status is `ok`, `error`, `timeout` or `rate_limited`. Response is text, including an empty string for a failed recording. |

Keep the JSON under 200,000 bytes and each response within 8,000 characters. The v1 accepted replies and synthetic prohibited labels are defined per case in `modules/response_review.py`. The evaluator checks the prohibited label first, accepts exact reference text after trimming and case folding, and routes other completed responses to manual review. Use this suite with recordings produced for these exact output contracts.

## Connect Gemini through the app

1. Open **Gemini settings** in your local browser. Enter the key in the **Gemini API key** password field. Select **Save and connect**. The first request lists models accessible to your account. The form clears on submission.
2. Select a text-capable model and click **Run live connection check**. This sends a fixed request for the word READY. Successful verification shows the model and token count if Google returns usage. Listing models alone is insufficient to verify generation.
3. To get a semantic review, submit a prompt under **Prompt review**, select the desired semantic review model, and click **Send analyzed prompt to Gemini**. This action sends that prompt to Google. Local hardening and recorded-response comparison continue to run locally.
4. To rotate the key, enter its replacement and connect again. Reopen the app and use **Save and connect** with the field empty to reuse the saved key. On Windows the app stores it under `%LOCALAPPDATA%\NeuralForge\PromptGuard\.env`. On other systems it uses the user configuration directory under `~/.config/NeuralForge/PromptGuard`. The file is plaintext and relies on user-profile permissions. Never include it in a submission.

## Interpreting results

- **PASS / FAIL** describe the specific observable contract for a completed response. An execution error has no security verdict.
- **INCONCLUSIVE** indicates insufficient evidence. A dash in score or rate means there were no eligible observations.
- **Structural findings** describe prompt wording. A decrease after editing is independent of the scoring fixture.
- **Demo fixture** is scripted. **Imported recording** describes uploaded evidence with uploader-declared conditions. The application independently verifies live connectivity only through the explicit connection check.

## Troubleshooting

| Symptom | Action |
|---|---|
| Module missing or unsupported widget argument | Use the same virtual-environment interpreter for installation and launch. Run `python -m pip check` with that interpreter. |
| Port already in use | Append `--server.port=8502` to the launch command and open the corresponding local URL. |
| Empty dashboard | Evaluate and save one pair. Confirm the selected recording source. |
| File rejected | Use UTF-8, the supplied case IDs, exact arm names and the size limits above. An execution error still needs a response string. |
| Connection rejected, no models or quota reached | Check key permissions and quota in your provider account, reconnect and choose a returned model supporting text. Retry the benign check. Raw provider errors are suppressed. |
| History cannot be opened or saved | Verify write permission for the project data directory. Preserve the database file before repairing or restoring it. |
| Prior history shows only summary fields | Earlier records have a different schema. Their execution counts are shown in a read-only index and are excluded from review scores. |

Run `.\.venv\Scripts\python.exe -m pytest tests -q` from the extracted folder for the release regression suite. See the testing report for the expected count and the live-evidence status.
