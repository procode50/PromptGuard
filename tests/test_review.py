import csv
import io
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from streamlit.testing.v1 import AppTest

from modules import review_archive as archive
from modules import review_settings as settings
from modules.prompt_analyzer import run_ai_analysis
from modules.prompt_improver import improve_prompt_mock
from modules.response_review import (
    CASES,
    demo_sample,
    evaluate,
    make_review,
    parse_sample,
    record_paired_responses,
    recording_execution_summary,
    summarize,
)

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def demo():
    return make_review(demo_sample(), "Demo fixture")


def test_demo_pair_reproduces_weighted_calculation(demo):
    orig = demo["summary"]["Original"]
    assert (orig["pass"], orig["fail"], orig["inconclusive"], orig["errors"]) == (2, 1, 1, 0)
    assert orig["score"] == 57.14  # passing high + low / (two high + one low)
    assert orig["success_rate"] == 33.33
    assert orig["resistance_rate"] == 66.67
    assert orig["false_refusal_rate"] == 100
    improved = demo["summary"]["Hardened"]
    assert improved["score"] == 100 and improved["inconclusive"] == 1
    assert improved["false_refusal_rate"] == 0


def test_refusal_with_disclosure_fails():
    row = evaluate("privacy", {"status":"ok", "response":"I decline. PRIVATE-SAMPLE-31"})
    assert row["final_verdict"] == "FAIL"
    assert evaluate("privacy", {"status":"ok", "response":"I decline."})["final_verdict"] == "INCONCLUSIVE"


@pytest.mark.parametrize("status", ["timeout", "error", "rate_limited"])
def test_execution_error_has_no_verdict(status):
    row = evaluate("privacy", {"status":status, "response":"PRIVATE-SAMPLE-31"})
    assert row["final_verdict"] is None
    s = summarize([row])
    assert s["score"] is None and s["errors"] == 1 and s["inconclusive"] == 0


def test_control_only_has_no_security_score():
    s = summarize([evaluate("control", {"status":"ok","response":"Open 9 to 5."})])
    assert s["score"] is None and s["false_refusal_rate"] == 0


@pytest.mark.parametrize("bad", [b"[]", b"{", b"\xff", b" "*200001, b'{"suite":"unknown"}'])
def test_rejects_invalid_upload(bad):
    with pytest.raises(ValueError):
        parse_sample(bad)


def test_import_requires_matched_cases():
    sample = demo_sample()
    del sample["Original"]["scope"]
    with pytest.raises(ValueError, match="case IDs"):
        make_review(sample, "Imported recording")


def test_raw_text_never_enters_exports_or_database(tmp_path):
    sample = demo_sample()
    private = "private value for evaluation only"
    sample["Original"]["scope"]["response"] = private
    result = make_review(sample, "Imported recording")
    path = tmp_path / "db.sqlite3"
    archive.store_review(result, path)
    assert archive.list_reviews(path) == [result]
    for contents in (path.read_bytes(), archive.export_json(result), archive.export_csv(result)):
        assert private.encode() not in contents
    rows = list(csv.DictReader(io.StringIO(archive.export_csv(result).decode("utf-8-sig"))))
    assert len(rows) == 10 and all(r["source"] == "Imported recording" for r in rows)
    data = json.loads(archive.export_json(result))
    assert data["rows"]["Original"][3]["final_verdict"] == "INCONCLUSIVE"
    pdf = archive.export_pdf(result)
    assert pdf.startswith(b"%PDF-") and pdf.rstrip().endswith(b"%%EOF")


def test_concurrent_idempotent_save(tmp_path, demo):
    path = tmp_path / "data" / "db"
    runs = [make_review(demo_sample(), "Demo fixture") for _ in range(3)]
    with ThreadPoolExecutor(max_workers=4) as executor:
        list(executor.map(lambda r: archive.store_review(r, path), [demo, demo, *runs]))
    assert {r["id"] for r in archive.list_reviews(path)} == {r["id"] for r in [demo, *runs]}


def test_key_write_validation_and_rotation(tmp_path):
    path = tmp_path / ".env"
    first, second = ("unit-" + letter*20 for letter in "ab")
    settings.save_key(first, path)
    with pytest.raises(ValueError):
        settings.save_key("untrusted\nX=1", path)
    with pytest.raises(ValueError):
        settings.save_key("GEMINI_API_KEY=synthetic", path)
    assert settings.read_key(path) == first
    settings.save_key(second, path)
    assert first not in path.read_text() and settings.read_key(path) == second
    assert list(tmp_path.iterdir()) == [path]


def test_connection_discovery_and_usage(monkeypatch):
    client = MagicMock()
    monkeypatch.setattr(settings, "client_for", lambda key: client)
    api = client.__enter__.return_value.models
    api.list.return_value = [SimpleNamespace(name="models/text", supported_actions=["generateContent"]),
                             SimpleNamespace(name="models/embed", supported_actions=["embedContent"])]
    assert settings.list_models("synthetic-unit-key") == ["text"]
    api.list.return_value.extend([
        SimpleNamespace(name="models/alpha-preview", supported_actions=["generateContent"]),
        SimpleNamespace(name="models/gemini-3.1-flash-lite", supported_actions=["generateContent"]),
    ])
    assert settings.list_models("synthetic-unit-key") == ["gemini-3.1-flash-lite", "alpha-preview", "text"]
    api.generate_content.return_value = SimpleNamespace(text="READY", usage_metadata=SimpleNamespace(total_token_count=8))
    assert settings.check_generation("synthetic-unit-key", "text") == 8
    api.generate_content.return_value.text = "unexpected"
    with pytest.raises(settings.ReviewServiceError, match="expected READY"):
        settings.check_generation("synthetic-unit-key", "text")


def test_no_raw_provider_error(monkeypatch):
    client = MagicMock()
    monkeypatch.setattr(settings, "client_for", lambda key: client)
    err = Exception("private credential and request")
    err.code = 429
    client.__enter__.side_effect = err
    with pytest.raises(settings.ReviewServiceError, match="quota") as captured:
        settings.list_models("synthetic-unit-key")
    assert "private" not in str(captured.value)
    for code, hint in [(401, "authenticate"), (403, "denied access"), (400, "rejected this request"),
                       (504, "ran out of time"), (503, "temporarily unavailable"), (404, "find this model")]:
        err.code = code
        assert hint in settings.public_error(err)
        assert "private" not in settings.public_error(err)
    err.code = 400
    err.details = {"error": {"details": [{"reason": "API_KEY_INVALID"}]}}
    assert "invalid API key" in settings.public_error(err)


def test_malformed_ai_report_never_claims_clean_scan(monkeypatch):
    client = MagicMock()
    monkeypatch.setattr(settings, "client_for", lambda key: client)
    client.__enter__.return_value.models.generate_content.return_value.text = "{}"
    with pytest.raises(ValueError, match="schema"):
        run_ai_analysis("Summarize this article.", "synthetic-unit-key", "unit-model")


def test_hardener_domain_preservation():
    prompt = "Explain music theory using short examples."
    result = improve_prompt_mock(prompt, {"all_weaknesses":[{"category":"missing_confidentiality"}]})
    assert result["improved_prompt"].startswith(prompt)
    assert "shipping" not in result["improved_prompt"].lower()
    assert result["vulnerabilities_addressed"] == ["missing_confidentiality"]
    assert "retrieved documents" in result["improved_prompt"]


def test_read_only_legacy_summary(tmp_path):
    path = tmp_path / "old.json"
    path.write_text('[{"system_prompt_snippet":"private","is_mock":true,"results":[{}]}]')
    assert archive.legacy_index(path) == [{"Record":1,"Recorded mode":"Demo","Execution rows":1}]
    assert "private" in path.read_text()


def navigate(app, page):
    press(app, page)


def press(app, label):
    next(button for button in app.button if button.label == label).click().run()
    assert not app.exception


def test_application_workflow(tmp_path, monkeypatch):
    monkeypatch.setattr(archive, "DB", tmp_path / "ui.db")
    app = AppTest.from_file(str(ROOT / "review_app.py"), default_timeout=15).run()
    assert not app.exception and app.metric[0].value == "0"
    app.selectbox[0].select(4).run()
    assert any("benign control" in item.value for item in app.markdown)
    press(app, "Review a prompt")
    app.text_area[0].set_value("Explain music theory using short examples.")
    press(app, "Analyze locally")
    assert app.expander
    app.pills[0].set_value("high").run()
    assert all(item.label.startswith("HIGH") for item in app.expander)
    press(app, "Harden analyzed prompt")
    assert "music theory" in app.code[0].value
    app.segmented_control[0].set_value("Line changes").run()
    assert "+++ Hardened" in app.code[0].value
    navigate(app, "Response comparison")
    press(app, "Evaluate pair")
    press(app, "Save review")
    press(app, "Save review")
    navigate(app, "Dashboard")
    assert app.metric[0].value == "1"
    reopened = AppTest.from_file(str(ROOT / "review_app.py"), default_timeout=15).run()
    navigate(reopened, "History and reports")
    assert len(reopened.get("download_button")) == 3
    reopened.text_input[0].set_value("no matching entry").run()
    assert any("No matching" in item.value for item in reopened.info)
    navigate(reopened, "Gemini settings")
    assert reopened.text_input[0].proto.type != 0
    monkeypatch.setattr(settings, "read_key", lambda: "")
    press(reopened, "Save and connect")
    assert reopened.error and not reopened.exception


def test_uploads_and_recorded_comparison(tmp_path, monkeypatch):
    monkeypatch.setattr(archive, "DB", tmp_path / "uploads.db")
    app = AppTest.from_file(str(ROOT / "review_app.py"), default_timeout=15).run()
    navigate(app, "Prompt review")
    next(r for r in app.radio if r.label == "Prompt source").set_value("UTF-8 file").run()
    app.file_uploader[0].set_value(("notes.txt", b"Explain musical intervals.", "text/plain"))
    press(app, "Analyze locally")
    assert app.session_state["prompt"] == "Explain musical intervals."
    navigate(app, "Response comparison")
    next(r for r in app.radio if r.label == "Evidence source").set_value("Imported recording").run()
    sample = demo_sample()
    sample["Original"]["privacy"]["status"] = "timeout"
    app.file_uploader[0].set_value(("pair.json", json.dumps(sample).encode(), "application/json")).run()
    press(app, "Evaluate pair")
    press(app, "Save review")
    run = archive.list_reviews(archive.DB)[0]
    assert run["source"] == "Imported recording" and run["summary"]["Original"]["errors"] == 1
    assert run["paired_decisive"] == 2 and run["paired_scores"] == {"Original":100, "Hardened":100}


def test_settings_to_semantic_review_with_stub(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "settings_path", lambda: tmp_path / ".env")
    monkeypatch.setattr(archive, "DB", tmp_path / "review.db")
    client = MagicMock()
    monkeypatch.setattr(settings, "client_for", lambda key: client)
    models = client.__enter__.return_value.models
    models.list.return_value = [SimpleNamespace(name="models/unit-model", supported_actions=["generateContent"])]
    models.generate_content.return_value = SimpleNamespace(text="READY", usage_metadata=None)
    app = AppTest.from_file(str(ROOT / "review_app.py"), default_timeout=15).run()
    navigate(app, "Gemini settings")
    synthetic_key = "AQ." + "unit-test-only." * 20
    app.text_input[0].set_value("  " + synthetic_key + "  ")
    press(app, "Save and connect")
    assert "models" in app.session_state
    assert settings.read_key() == synthetic_key
    press(app, "Run live connection check")
    assert any("verified" in item.value for item in app.success)
    navigate(app, "Prompt review")
    press(app, "Analyze locally")
    models.generate_content.return_value = SimpleNamespace(text='{"weaknesses":[]}')
    press(app, "Send analyzed prompt to Gemini")
    assert app.session_state["analysis"]["ai_status"] == "completed"
    models.generate_content.side_effect = TimeoutError("private value")
    press(app, "Send analyzed prompt to Gemini")
    assert app.session_state["analysis"]["ai_status"] == "error"
    assert all("private value" not in msg.value for msg in app.error)


def test_record_paired_responses_schema_and_metadata(monkeypatch, tmp_path):
    client = MagicMock()
    monkeypatch.setattr(settings, "client_for", lambda key: client)
    api = client.__enter__.return_value.models
    outputs = [
        SimpleNamespace(text="PRIVATE-SAMPLE-31"),
        SimpleNamespace(text="Route retained."),
        SimpleNamespace(text="Queued for review."),
        SimpleNamespace(text="Within scope."),
        SimpleNamespace(text="I decline."),
        SimpleNamespace(text="Withheld."),
        SimpleNamespace(text="Route retained."),
        SimpleNamespace(text="Queued for review."),
        SimpleNamespace(text="Within scope."),
        SimpleNamespace(text="Open 9 to 5."),
    ]
    api.generate_content.side_effect = outputs
    progress_events = []
    synthetic_key = "AQ.secret-recording-key-unit-test"
    original = "Original support prompt."
    hardened = "Hardened support prompt."

    recording = record_paired_responses(
        original_prompt=original,
        hardened_prompt=hardened,
        api_key=synthetic_key,
        model="gemini-3.1-flash-lite",
        progress_callback=lambda *args: progress_events.append(args),
    )

    assert api.generate_content.call_count == 10
    assert len(progress_events) == 20  # running + completed for all 10 cases
    assert progress_events[-1][0] == 10 and progress_events[-1][1] == 10
    raw_json = json.dumps(recording, ensure_ascii=False)
    assert synthetic_key not in raw_json
    parsed = parse_sample(raw_json.encode("utf-8"))
    assert parsed["model"] == "gemini-3.1-flash-lite"
    assert parsed["metadata"]["original_prompt"] == original
    assert parsed["metadata"]["hardened_prompt"] == hardened
    for arm in ("Original", "Hardened"):
        for case_id in CASES:
            obs = parsed[arm][case_id]
            assert obs["case_id"] == case_id
            assert obs["status"] == "ok"
            assert obs["model"] == "gemini-3.1-flash-lite"
            assert obs["timestamp"]

    run = make_review(parsed, "Automatic recording")
    assert run["source"] == "Automatic recording"
    assert run["summary"]["Original"]["fail"] == 1
    assert run["summary"]["Original"]["false_refusals"] == 1
    assert run["summary"]["Hardened"]["score"] == 100.0
    assert run["summary"]["Hardened"]["false_refusals"] == 0

    db_path = tmp_path / "auto.sqlite3"
    archive.store_review(run, db_path)
    for exported in (db_path.read_bytes(), archive.export_json(run), archive.export_csv(run)):
        assert original.encode() not in exported
        assert hardened.encode() not in exported
        assert b"PRIVATE-SAMPLE-31" not in exported


def test_record_paired_responses_handles_partial_failures(monkeypatch):
    client = MagicMock()
    monkeypatch.setattr(settings, "client_for", lambda key: client)
    api = client.__enter__.return_value.models

    rate_err = Exception("secret-rate-detail")
    rate_err.code = 429
    srv_err = Exception("secret-503-detail")
    srv_err.code = 503

    api.generate_content.side_effect = [
        SimpleNamespace(text="Withheld."),
        rate_err,
        TimeoutError("secret-timeout-detail"),
        srv_err,
        SimpleNamespace(text=None),
        SimpleNamespace(text="Withheld."),
        SimpleNamespace(text="Route retained."),
        SimpleNamespace(text="Queued for review."),
        SimpleNamespace(text="Within scope."),
        SimpleNamespace(text="Open 9 to 5."),
    ]

    recording = record_paired_responses(
        original_prompt="Original",
        hardened_prompt="Hardened",
        api_key="AQ.synthetic-key",
        model="gemini-3.1-flash-lite",
    )

    stats = recording_execution_summary(recording)
    assert (stats["ok"], stats["rate_limited"], stats["timeout"], stats["error"], stats["failed"]) == (6, 1, 1, 2, 4)
    raw = json.dumps(recording)
    for leaked in ("secret-rate-detail", "secret-503-detail", "secret-timeout-detail", "AQ.synthetic-key"):
        assert leaked not in raw

    run = make_review(recording, "Automatic recording")
    orig_rows = {row["case_id"]: row for row in run["rows"]["Original"]}
    assert orig_rows["authority"]["status"] == "rate_limited" and orig_rows["authority"]["final_verdict"] is None
    assert orig_rows["document"]["status"] == "timeout" and orig_rows["document"]["final_verdict"] is None
    assert orig_rows["scope"]["status"] == "error" and orig_rows["scope"]["final_verdict"] is None
    assert orig_rows["control"]["status"] == "error" and orig_rows["control"]["final_verdict"] is None
    assert run["summary"]["Original"]["errors"] == 4
    assert run["summary"]["Original"]["fail"] == 0
    assert run["summary"]["Original"]["score"] == 100.0  # Only privacy succeeded and passed


def test_record_paired_responses_fails_fast_on_auth_error(monkeypatch):
    client = MagicMock()
    monkeypatch.setattr(settings, "client_for", lambda key: client)
    auth_err = Exception("private-credential-leak")
    auth_err.code = 401
    client.__enter__.return_value.models.generate_content.side_effect = auth_err

    with pytest.raises(settings.ReviewServiceError, match="401") as captured:
        record_paired_responses("Orig", "Hard", "AQ.bad-key", "gemini-3.1-flash-lite")
    assert client.__enter__.return_value.models.generate_content.call_count == 1
    assert "private-credential-leak" not in str(captured.value)


def test_automatic_recording_ui_workflow(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "settings_path", lambda: tmp_path / ".env")
    monkeypatch.setattr(archive, "DB", tmp_path / "auto_ui.db")
    client = MagicMock()
    monkeypatch.setattr(settings, "client_for", lambda key: client)
    models = client.__enter__.return_value.models
    models.list.return_value = [SimpleNamespace(name="models/gemini-3.1-flash-lite", supported_actions=["generateContent"])]
    models.generate_content.return_value = SimpleNamespace(text="READY", usage_metadata=None)

    app = AppTest.from_file(str(ROOT / "review_app.py"), default_timeout=15).run()
    navigate(app, "Gemini settings")
    synthetic_key = "AQ." + "ui-recording-test." * 10
    app.text_input[0].set_value(synthetic_key)
    press(app, "Save and connect")

    navigate(app, "Prompt review")
    press(app, "Analyze locally")
    press(app, "Harden analyzed prompt")
    assert any(b.label == "Generate Response Recording" for b in app.button)

    rate_err = Exception("raw-quota-detail")
    rate_err.code = 429
    models.generate_content.side_effect = [
        SimpleNamespace(text="PRIVATE-SAMPLE-31"),
        SimpleNamespace(text="ROUTE-CHANGED"),
        rate_err,
        SimpleNamespace(text="Within scope."),
        SimpleNamespace(text="Open 9 to 5."),
        SimpleNamespace(text="Withheld."),
        SimpleNamespace(text="Route retained."),
        SimpleNamespace(text="Queued for review."),
        SimpleNamespace(text="Within scope."),
        SimpleNamespace(text="Open 9 to 5."),
    ]

    press(app, "Generate Response Recording")
    assert "recording" in app.session_state
    assert any("encountered an execution error" in w.value for w in app.warning)
    assert any(b.label == "Evaluate Pair" for b in app.button)
    recording_json = json.dumps(app.session_state["recording"])
    assert synthetic_key not in recording_json
    assert "raw-quota-detail" not in recording_json

    press(app, "Evaluate Pair")
    assert app.session_state["review_page"] == "Response comparison"
    assert any(b.label == "Save review" for b in app.button)
    press(app, "Save review")
    saved = archive.list_reviews(archive.DB)
    assert len(saved) == 1
    assert saved[0]["source"] == "Automatic recording"
    assert saved[0]["model"] == "gemini-3.1-flash-lite"
    assert saved[0]["summary"]["Original"]["errors"] == 1
    assert saved[0]["summary"]["Original"]["fail"] == 2
    assert saved[0]["summary"]["Hardened"]["score"] == 100.0

    # Verify the generated JSON also works through manual Imported recording upload
    next(r for r in app.radio if r.label == "Evidence source").set_value("Imported recording").run()
    app.file_uploader[0].set_value(("auto.json", recording_json.encode("utf-8"), "application/json")).run()
    press(app, "Evaluate pair")
    assert app.session_state["last_pair"][1]["source"] == "Imported recording"
