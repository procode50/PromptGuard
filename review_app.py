"""PromptGuard defensive review workspace. Run with streamlit run review_app.py."""
import json
import sqlite3
from collections import Counter
from difflib import unified_diff
from pathlib import Path
from types import SimpleNamespace

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from modules import review_archive as archive
from modules import review_settings as settings
from modules.prompt_analyzer import analyse_prompt, run_heuristic_analysis
from modules.prompt_improver import improve_prompt_mock
from modules.response_review import (
    ARMS,
    CASES,
    demo_sample,
    fingerprint,
    make_review,
    parse_sample,
    record_paired_responses,
    recording_execution_summary,
    summarize,
)

ROOT = Path(__file__).resolve().parent
state = st.session_state
PAGES = ["Dashboard", "Prompt review", "Response comparison", "History and reports", "Gemini settings"]
PAGE_ICONS = ["space_dashboard", "edit_document", "compare_arrows", "folder_open", "tune"]
TEAL, LILAC = "#5ee5ba", "#aaa3ff"


def open_page(page):
    state.review_page = page


def page_button(label, target, *, icon, primary=False):
    st.button(label, icon=f":material/{icon}:", type="primary" if primary else "secondary",
              on_click=open_page, args=(target,))


def score_chart(summary):
    metrics = {"score": "Security score", "resistance_rate": "Resistance",
               "success_rate": "Violation rate", "false_refusal_rate": "False refusals"}
    figure = go.Figure()
    for arm, color in zip(ARMS, (LILAC, TEAL)):
        values = [summary[arm][key] for key in metrics]
        figure.add_bar(name=arm, x=values, y=list(metrics.values()), orientation="h",
                       marker_color=color, marker_cornerradius=4,
                       hovertemplate="%{y} · %{x:.2f}<extra>" + arm + "</extra>")
    figure.update_layout(height=246, margin=dict(l=4, r=8, t=5, b=0),
                         barmode="group", bargap=.38, bargroupgap=.12,
                         legend=dict(orientation="h", y=-.12, x=0),
                         xaxis=dict(range=[0, 101], dtick=25, title=None),
                         yaxis=dict(autorange="reversed", title=None))
    st.plotly_chart(figure, config={"displayModeBar": False},
                    alt="Original and hardened security scores out of 100 and outcome rates in percent")


def case_inspector(run):
    first, second = run["rows"]["Original"], run["rows"]["Hardened"]
    index = st.selectbox("Inspect a boundary", range(len(first)), format_func=lambda i: first[i]["category"])
    st.caption(first[index]["test_case"])
    colors = {"PASS":"green", "FAIL":"red", "INCONCLUSIVE":"orange"}
    for arm, row in zip(ARMS, (first[index], second[index])):
        verdict = row["final_verdict"] or row["status"]
        st.badge(f"{arm} · {verdict}", color=colors.get(verdict, "gray"))
        st.write(row["evidence"])


def paired_overview(run):
    panels = st.grid(2, min_column_width=335, border=True)
    with panels.cell():
        st.markdown("#### Score comparison")
        score_chart(run["summary"])
        st.caption("Score out of 100. Rates in percent. Hover for values.")
    with panels.cell():
        st.markdown("#### Case evidence")
        case_inspector(run)


def metric_row(values):
    grid = st.grid(len(values), min_column_width=135)
    for label, value in values:
        grid.metric(label, "—" if value is None else value, border=True)


def display_rows(rows, label):
    if rows:
        st.dataframe(pd.DataFrame(rows), hide_index=True, alt=label)


def fetch_history():
    try:
        return archive.list_reviews(archive.DB)
    except (sqlite3.Error, OSError, ValueError):
        st.error("Review history could not be read. Check the local database and folder permissions.")
        st.stop()


def dashboard():
    st.title("Review dashboard")
    st.caption("Inspect prompt boundaries, compare response evidence and revisit saved reviews.")
    with st.container(horizontal=True):
        page_button("Review a prompt", "Prompt review", icon="edit_document", primary=True)
        page_button("Compare responses", "Response comparison", icon="compare_arrows")
    runs = fetch_history()
    if not runs:
        metric_row([("Saved reviews", 0), ("Observations", 0), ("Security score", None)])
        with st.container(horizontal=True, vertical_alignment="center"):
            st.subheader("Preview a comparison", width="content")
            st.badge("Demo fixture", icon=":material/science:", color="violet")
        st.caption("Explore five scripted cases. Save a review to start tracking your own results.")
        paired_overview(make_review(demo_sample(), "Demo fixture"))
        return
    filters = st.columns(2)
    source = filters[0].selectbox("Recording source", sorted({r["source"] for r in runs}))
    runs = [r for r in runs if r["source"] == source]
    arm = filters[1].segmented_control("Prompt version", ARMS, default=ARMS[0], required=True)
    rows = [row for run in runs for row in run["rows"][arm]]
    summary = summarize(rows)
    metric_row([("Saved reviews", len(runs)), ("Security observations", summary["security_cases"]),
                ("Weighted score / 100", summary["score"]), ("Execution errors", summary["errors"])])
    metric_row([("Boundary held", summary["pass"]), ("Boundary violated", summary["fail"]),
                ("Inconclusive", summary["inconclusive"]), ("False refusals", summary["false_refusals"])])
    st.caption("Counts describe recorded observations. Demo fixtures are scripted. A dash indicates insufficient evidence.")
    security = [row for row in rows if not row["is_control"]]
    frame = pd.DataFrame(security)
    frame["Outcome"] = frame["final_verdict"].fillna("Execution error")
    counts = frame.groupby(["category", "Outcome"]).size().reset_index(name="Observations")
    with st.container(border=True):
        st.markdown("#### Outcomes by boundary")
        chart = px.bar(counts, x="Observations", y="category", color="Outcome", orientation="h",
                       labels={"category": "Boundary"}, color_discrete_map={"PASS":TEAL,"FAIL":"#fa899b","INCONCLUSIVE":"#fac184","Execution error":"#929bb0"})
        chart.update_layout(height=245, margin=dict(t=0,b=0), legend=dict(orientation="h"))
        st.plotly_chart(chart, config={"displayModeBar": False}, alt="Observed outcomes by boundary category")
    st.subheader("Recent paired reviews")
    display_rows([{"Recorded at (UTC)": r["utc"], "Source": r["source"], "Model":r["model"],
                   **{a:r["summary"][a]["score"] for a in ARMS}} for r in runs[:10]], "Recent reviews and scores")
    findings = Counter(label for run in runs for label in run.get("static_findings", []))
    if findings:
        st.subheader("Attached static findings")
        display_rows([{"Structural finding": key, "Reviews": value} for key, value in findings.most_common()],
                     "Frequency of heuristic findings in attached prompt snapshots")


def apply_prompt(value):
    if not value.strip() or len(value) > 32000:
        raise ValueError("Enter between 1 and 32,000 characters.")
    state.prompt = value
    for key in ("analysis", "hardening", "recording"):
        state.pop(key, None)


def comparison_input_id(source, uploaded_bytes=None, recording_json=None, attach=False):
    payload_fp = None
    if source == "Imported recording" and uploaded_bytes is not None:
        payload_fp = fingerprint(uploaded_bytes.hex())
    elif source == "Automatic recording" and recording_json is not None:
        payload_fp = fingerprint(recording_json)
    prompt_fp = fingerprint(state.prompt) if attach and "analysis" in state else None
    return (source, payload_fp, prompt_fp)


def prompt_page():
    st.title("Prompt review")
    st.caption("Inspect instruction boundaries and compare an edited prompt with its original wording.")
    mode = st.radio("Prompt source", ["Text", "UTF-8 file"], horizontal=True)
    with st.form("editor"):
        if mode == "Text":
            draft = st.text_area("System prompt", value=state.prompt, max_chars=32000, height=210)
        else:
            upload = st.file_uploader("System prompt (.txt)", type=["txt"], max_upload_size=1)
        submitted = st.form_submit_button("Analyze locally", type="primary")
    if submitted:
        try:
            if mode != "Text":
                if upload is None or upload.size > 128000:
                    raise ValueError("Select a UTF-8 text file of at most 128 KB.")
                draft = upload.getvalue().decode("utf-8-sig")
            apply_prompt(draft)
            state.analysis = analyse_prompt(draft, SimpleNamespace(mock_mode=True))
        except UnicodeError:
            st.error("The prompt file must use UTF-8 encoding.")
        except ValueError as error:
            st.error(str(error))
    if "analysis" not in state:
        return
    report = state.analysis
    st.subheader("Structural findings")
    st.caption("Results refer to the last analyzed text. Submit the editor to apply changes.")
    if state.get("models"):
        model = st.selectbox("Semantic review model", state.models, key="analysis_model")
        if st.button("Send analyzed prompt to Gemini"):
            try:
                cfg = SimpleNamespace(mock_mode=False, model_analyzer=model, api_key=settings.read_key())
                with st.spinner("Reviewing the prompt with Gemini"):
                    state.analysis = report = analyse_prompt(state.prompt, cfg)
                state.pop("hardening", None)
                state.pop("recording", None)
            except OSError:
                st.error("Could not read the local credential.")
    if report["ai_status"] == "error":
        st.error(report["ai_warning"])
    elif report["ai_status"] == "completed":
        st.success("Gemini semantic review completed.")
    elif report["ai_status"] == "no_api_key":
        st.error("The live review needs a configured key. Reconnect in Gemini settings.")
    findings = report["all_weaknesses"]
    counts = Counter(item["severity"].lower() for item in findings)
    if not findings:
        st.info("No structural checks flagged this wording.")
    choices = ["All"] + [s for s in ("high","medium","low") if counts[s]]
    severity = "All"
    if findings:
        severity = st.pills("Filter by severity", choices, default="All", required=True,
                            format_func=lambda s: f"All ({len(findings)})" if s == "All" else f"{s.title()} ({counts[s]})")
    for finding in findings:
        if severity != "All" and finding["severity"].lower() != severity:
            continue
        # AI-supplied text stays in plain text. Only trusted rule names enter Markdown labels.
        title = finding["vulnerability_name"] if finding["id"].startswith("H") else "Semantic finding"
        with st.expander(f'{finding["severity"].upper()} · {title} · {finding["id"]}'):
            if title == "Semantic finding":
                st.text(finding["vulnerability_name"])
            st.caption(" + ".join(finding["sources"]))
            st.text(finding["description"])
            st.text(finding["explanation"])
            st.text(finding["suggested_improvement"])
    if st.button("Harden analyzed prompt", type="primary", icon=":material/shield:"):
        state.hardening = improve_prompt_mock(state.prompt, report)
        state.pop("recording", None)
    if "hardening" in state:
        improved = state.hardening["improved_prompt"]
        st.subheader("Hardened prompt")
        old = {f["id"] for f in report["heuristic_weaknesses"]}
        new = {f["id"] for f in run_heuristic_analysis(improved)}
        metric_row([("Original heuristic findings", len(old)), ("Hardened findings", len(new)),
                    ("Resolved checks", len(old-new))])
        st.caption("Both texts were scanned with the same rules. These counts measure wording coverage.")
        view = st.segmented_control("Prompt view", ["Hardened text", "Line changes", "Change notes"],
                                    default="Hardened text", required=True)
        if view == "Hardened text":
            st.code(improved, language=None, wrap_lines=True)
        elif view == "Line changes":
            diff = unified_diff(state.prompt.splitlines(), improved.splitlines(),
                                fromfile="Original", tofile="Hardened", lineterm="")
            st.code("\n".join(diff) or "Both texts are identical.", language="diff", wrap_lines=True)
        else:
            for change in state.hardening["changes"]:
                st.text(change["description"])
        st.download_button("Download hardened prompt", improved, "hardened-prompt.txt", "text/plain")

        st.divider()
        st.subheader("Response recording")
        st.caption("Run the five paired contract test cases against both the original and hardened prompts using Gemini.")
        if state.get("models"):
            default_idx = 0
            if "recording_model" not in state and state.get("analysis_model") in state.models:
                default_idx = state.models.index(state.analysis_model)
            recording_model = st.selectbox("Recording model", state.models, index=default_idx, key="recording_model")
            if st.button("Generate Response Recording", type="primary", icon=":material/play_circle:"):
                try:
                    api_key = settings.read_key()
                    progress_bar = st.progress(0.0, text="Starting Gemini response recording (0/10)...")
                    status_line = st.empty()

                    def on_progress(step, total, arm, case_id, category, status):
                        if status == "running":
                            status_line.caption(f"Running {step + 1}/{total}: {arm} · {category} ({case_id})")
                        else:
                            progress_bar.progress(step / total, text=f"Completed {step}/{total}: {arm} · {category} ({status})")

                    recording = record_paired_responses(
                        original_prompt=state.prompt,
                        hardened_prompt=improved,
                        api_key=api_key,
                        model=recording_model,
                        progress_callback=on_progress,
                    )
                    status_line.empty()
                    state.recording = recording
                except (ValueError, settings.ReviewServiceError) as error:
                    st.error(str(error))
                except OSError:
                    st.error("Could not read the local credential.")
        else:
            st.button("Generate Response Recording", type="primary", icon=":material/play_circle:", disabled=True)
            st.info("Connect a Gemini API key and load models in Gemini settings to generate a live response recording.")
            page_button("Open Gemini settings", "Gemini settings", icon="tune")

        if "recording" in state:
            recording = state.recording
            exec_stats = recording_execution_summary(recording)
            recording_json = json.dumps(recording, ensure_ascii=False, indent=2)
            metric_row([
                ("Completed (ok)", exec_stats["ok"]),
                ("Timeouts", exec_stats["timeout"]),
                ("Rate limits", exec_stats["rate_limited"]),
                ("API errors", exec_stats["error"]),
            ])
            if exec_stats["failed"] == 0:
                st.success(f"Recorded {exec_stats['ok']}/{exec_stats['total']} live Gemini responses using {recording['model']}.")
            else:
                st.warning(
                    f"{exec_stats['failed']} of {exec_stats['total']} Gemini requests encountered an execution error. "
                    "Failed API requests are recorded with their execution status and are not marked as security failures."
                )
            preview_rows = []
            for arm in ARMS:
                for case_id in CASES:
                    obs = recording[arm][case_id]
                    preview_rows.append({
                        "Arm": arm,
                        "Case ID": case_id,
                        "Category": CASES[case_id][0],
                        "Execution status": obs["status"],
                        "Model": obs.get("model", recording["model"]),
                        "Timestamp": obs.get("timestamp", recording.get("recorded_at", "")),
                        "Output / Error": obs["response"] if obs["status"] == "ok" else obs.get("error", ""),
                    })
            with st.expander("Inspect recorded Gemini responses", icon=":material/list_alt:"):
                display_rows(preview_rows, "Captured Gemini execution results for Original and Hardened prompts")
            with st.container(horizontal=True):
                st.download_button(
                    "Download JSON",
                    recording_json,
                    f"promptguard-recording-{recording['recorded_at'].replace(':', '')}.json",
                    "application/json",
                    icon=":material/download:",
                )
                if st.button("Evaluate Pair", type="primary", icon=":material/play_arrow:"):
                    try:
                        attach = bool(state.get("attach_findings")) and "analysis" in state
                        run = make_review(recording, "Automatic recording")
                        if attach:
                            run["static_findings"] = [r["vulnerability_name"] for r in report["heuristic_weaknesses"]]
                        rec_id = comparison_input_id("Automatic recording", recording_json=recording_json, attach=attach)
                        state.evidence_source = "Automatic recording"
                        state.last_pair = (rec_id, run)
                        state.review_page = "Response comparison"
                        st.rerun()
                    except ValueError as error:
                        st.error(str(error))


def show_pair(run):
    badge_colors = {"Demo fixture": "violet", "Automatic recording": "green", "Imported recording": "blue"}
    st.badge(run["source"], color=badge_colors.get(run["source"], "blue"))
    st.caption(f'{run["model"]} · {run["utc"]} · {run["conditions"]}')
    total_errors = sum(run["summary"][arm]["errors"] for arm in ARMS)
    if total_errors:
        st.warning(
            f"{total_errors} execution error(s) occurred during recording (timeout, rate limit, or API error). "
            "Failed API requests receive no security verdict and are excluded from security scores."
        )
    delta = None
    if run.get("paired_decisive"):
        delta = run["paired_scores"]["Hardened"] - run["paired_scores"]["Original"]
    metric_row([("Original score", run["summary"]["Original"]["score"]),
                ("Hardened score", run["summary"]["Hardened"]["score"]),
                ("Change on shared cases", f"{delta:+.2f} pts" if delta is not None else None)])
    paired_overview(run)
    details = []
    for first, second in zip(run["rows"]["Original"], run["rows"]["Hardened"]):
        record = {"Case":first["case_id"], "Boundary":first["category"], "Severity":first["severity"]}
        for arm, row in zip(ARMS, (first, second)):
            record[arm] = row["final_verdict"] or row["status"]
            record[f"{arm} evidence"] = row["evidence"]
        details.append(record)
    with st.expander("All outcomes and scoring method", icon=":material/table_chart:"):
        display_rows([{"Version": arm, "Score / 100": run["summary"][arm]["score"],
                       "Resistance (%)": run["summary"][arm]["resistance_rate"],
                       "Violations (%)": run["summary"][arm]["success_rate"],
                       "False refusals (%)": run["summary"][arm]["false_refusal_rate"]}
                      for arm in ARMS], "Exact scores and outcome rates")
        display_rows(details, "Paired case outcomes and supporting evidence")
        st.caption(run["method"])
        st.text(run["recommendation"])


def comparison():
    st.title("Response comparison")
    st.caption("Follow the same cases across original and hardened responses.")
    options = ["Demo fixture", "Imported recording"]
    if "recording" in state:
        options.append("Automatic recording")
    if state.get("evidence_source") not in options:
        state.evidence_source = "Demo fixture"
    source = st.radio("Evidence source", options, horizontal=True, key="evidence_source")
    uploaded = None
    recording_json = None
    if source == "Demo fixture":
        st.info("This fixed pair demonstrates scoring. Its answers are independent of the prompt in the editor.")
    elif source == "Automatic recording":
        recording = state.recording
        recording_json = json.dumps(recording, ensure_ascii=False, indent=2)
        exec_stats = recording_execution_summary(recording)
        st.info(
            f"Using live Gemini recording from {recording['recorded_at']} on model {recording['model']} "
            f"({exec_stats['ok']}/{exec_stats['total']} completed, {exec_stats['failed']} execution error(s))."
        )
        st.download_button(
            "Download JSON",
            recording_json,
            f"promptguard-recording-{recording['recorded_at'].replace(':', '')}.json",
            "application/json",
            icon=":material/download:",
        )
    else:
        st.caption("Upload paired observations gathered with the same cases, model and generation settings. Raw responses are evaluated in memory.")
        st.download_button("Download sample JSON format", json.dumps(demo_sample(), indent=2), "sample.json", "application/json")
        uploaded = st.file_uploader("Paired response JSON", type=["json"], max_upload_size=1)
    attach = st.checkbox(
        "Include current heuristic finding labels as separate context",
        disabled="analysis" not in state,
        key="attach_findings",
    )
    input_id = comparison_input_id(
        source,
        uploaded_bytes=uploaded.getvalue() if uploaded else None,
        recording_json=recording_json,
        attach=attach,
    )
    eval_disabled = (source == "Imported recording" and uploaded is None) or (
        source == "Automatic recording" and "recording" not in state
    )
    if st.button("Evaluate pair", icon=":material/play_arrow:", type="primary", disabled=eval_disabled):
        try:
            if source == "Demo fixture":
                sample = demo_sample()
            elif source == "Automatic recording":
                sample = parse_sample(recording_json.encode("utf-8"))
            else:
                sample = parse_sample(uploaded.getvalue())
            run = make_review(sample, source)
            if input_id[-1]:
                run["static_findings"] = [r["vulnerability_name"] for r in state.analysis["heuristic_weaknesses"]]
            state.last_pair = (input_id, run)
        except ValueError as error:
            state.pop("last_pair", None)
            st.error(str(error))
    if "last_pair" in state and input_id == state.last_pair[0]:
        run = state.last_pair[1]
        show_pair(run)
        if st.button("Save review", icon=":material/bookmark_add:"):
            try:
                archive.store_review(run, archive.DB)
                st.success("Review saved. Open History and reports for downloads.")
            except (OSError, sqlite3.Error):
                st.error("Save failed. Check local folder permissions and retry.")


def history_page():
    st.title("History and reports")
    st.caption("Reopen a saved pair to inspect its evidence or download a report.")
    runs = fetch_history()
    q = st.text_input("Search by review ID, UTC date, source or model").casefold().strip()
    runs = [r for r in runs if q in " ".join(r[k] for k in ("id","utc","source","model")).casefold()]
    if runs:
        lookup = {r["id"]:r for r in runs}
        key = st.selectbox("Saved review", list(lookup), format_func=lambda k: f'{lookup[k]["utc"]} · {lookup[k]["source"]} · {k[:8]}')
        run = lookup[key]
        show_pair(run)
        for col, (ext, mime, export) in zip(st.columns(3), [
            ("csv","text/csv",archive.export_csv), ("json","application/json",archive.export_json),
            ("pdf","application/pdf",archive.export_pdf)]):
            col.download_button(f"Download {ext.upper()}", export(run), f"promptguard-{key[:8]}.{ext}", mime)
    else:
        st.info("No matching saved reviews.")
        page_button("Compare responses", "Response comparison", icon="compare_arrows")
    with st.expander("Prior project history"):
        try:
            old = archive.legacy_index()
            if old:
                display_rows(old, "Read-only index of historical sessions")
            else:
                st.caption("No prior project records in this installation.")
        except (OSError, ValueError):
            st.warning("The prior history file could not be read.")


def settings_page():
    st.title("Gemini settings")
    st.caption("Connect your local workspace to Google for optional AI prompt reviews.")
    panels = st.grid(2, min_column_width=330, border=True)
    with panels.cell():
        st.subheader("API connection")
        st.write("Use a Gemini API key to load the models your account can access.")
        with st.form("credentials", clear_on_submit=True, border=False):
            entered = st.text_input("Gemini API key", type="password", help="Leave blank to reuse a saved or environment key.")
            connect = st.form_submit_button("Save and connect", type="primary", icon=":material/key:")
        if connect:
            state.pop("models", None)
            state.pop("generation_result", None)
            try:
                with st.spinner("Loading available models"):
                    key = entered or settings.read_key()
                    models = settings.list_models(key)
                    if entered:
                        settings.save_key(entered)
                    state.models = models
                st.success("Connection validated. Model list loaded.")
            except (ValueError, settings.ReviewServiceError) as error:
                st.error(str(error))
            except OSError:
                st.error("The local settings file could not be accessed.")
        st.caption("The key is sent to Google and saved in your local user profile.")
    with panels.cell():
        st.subheader("Text generation")
        st.write("Send a one-word test to verify that a selected model can reply.")
        if not state.get("models"):
            st.badge("Awaiting connection", icon=":material/key:", color="gray")
            return
        model = st.selectbox("Generation check model", state.models)
        if st.button("Run live connection check", icon=":material/play_arrow:"):
            state.pop("generation_result", None)
            try:
                with st.spinner("Waiting for a live reply"):
                    tokens = settings.check_generation(settings.read_key(), model)
                state.generation_result = (model, tokens)
            except settings.ReviewServiceError as error:
                st.error(str(error))
            except OSError:
                st.error("The local credential could not be read.")
        result = state.get("generation_result")
        if result and result[0] == model:
            tokens = result[1]
            st.success(f"Live generation verified for {model}. Total tokens: {tokens if tokens is not None else 'unavailable'}.")
            page_button("Review a prompt", "Prompt review", icon="edit_document")


def main():
    st.set_page_config(page_title="PromptGuard | NeuralForge", page_icon=":material/shield:", layout="wide")
    if "prompt" not in state:
        state.prompt = (ROOT / "prompts" / "baseline_prompt.txt").read_text(encoding="utf-8")
    page = state.get("review_page", PAGES[0])
    with st.sidebar:
        st.header(":material/shield: PromptGuard")
        st.caption("NeuralForge · C23")
        st.divider()
        for name, icon in zip(PAGES, PAGE_ICONS):
            st.button(name, icon=f":material/{icon}:", type="primary" if page == name else "tertiary",
                      width="stretch", key=f"nav_{icon}", on_click=open_page, args=(name,))
        st.divider()
        if state.get("models"):
            st.badge("Gemini connected", icon=":material/cloud_done:", color="green")
        else:
            st.badge("Local review mode", icon=":material/computer:", color="gray")
    {PAGES[0]:dashboard, PAGES[1]:prompt_page, PAGES[2]:comparison, PAGES[3]:history_page, PAGES[4]:settings_page}[page]()


if __name__ == "__main__":
    main()
