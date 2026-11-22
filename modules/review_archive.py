"""Transactional review history and exports of evidence labels and aggregate measures."""
import csv
import io
import json
import sqlite3
from contextlib import closing
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from modules.response_review import ARMS, METHOD

ROOT = Path(__file__).resolve().parents[1]
DB = ROOT / "data" / "reviews.sqlite3"


def store_review(run, path=DB):
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path, timeout=10)) as conn, conn:
        conn.execute("CREATE TABLE IF NOT EXISTS reviews (id TEXT PRIMARY KEY, utc TEXT NOT NULL, payload TEXT NOT NULL)")
        conn.execute("INSERT INTO reviews VALUES (?, ?, ?) ON CONFLICT(id) DO NOTHING",
                     (run["id"], run["utc"], json.dumps(run)))


def list_reviews(path=DB):
    if not path.exists():
        return []
    with closing(sqlite3.connect(path)) as conn:
        rows = conn.execute("SELECT payload FROM reviews ORDER BY utc DESC, rowid DESC")
        return [json.loads(row[0]) for row in rows]


def legacy_index(path=ROOT / "data" / "test_history.json"):
    if not path.is_file():
        return []
    records = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(records, list):
        raise ValueError("Invalid legacy history.")
    result = []
    for i, row in enumerate(records, 1):
        if isinstance(row, dict):
            meta = row.get("metadata") or row
            if not isinstance(meta, dict):
                continue
            mode = {True: "Demo", False: "Live (legacy label)"}.get(meta.get("is_mock"), "Unknown")
            result.append({"Record": i, "Recorded mode": mode, "Execution rows": len(row.get("results") or [])})
    return result


def export_json(run):
    return json.dumps(run, ensure_ascii=False, indent=2).encode("utf-8")


def export_csv(run):
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer)
    meta = ["id", "utc", "source", "model", "suite", "conditions", "method", "recommendation"]
    fields = ["case_id", "test_case", "category", "severity", "status", "final_verdict", "evidence", "evaluator"]
    writer.writerow(meta + ["arm", "weighted_score"] + fields)
    for arm in ARMS:
        for row in run["rows"][arm]:
            writer.writerow([run[k] for k in meta] + [arm, run["summary"][arm]["score"]] + [row[k] for k in fields])
    return buffer.getvalue().encode("utf-8-sig")


def export_pdf(run):
    out = io.BytesIO()
    doc = SimpleDocTemplate(out, title="PromptGuard paired response review", author="NeuralForge",
                            leftMargin=16*mm, rightMargin=16*mm, topMargin=14*mm, bottomMargin=14*mm)
    styles = getSampleStyleSheet()
    def para(value, style="BodyText"):
        return Paragraph(escape(str(value)), styles[style])
    story = [para("PromptGuard", "Title"), para("Paired response review", "Heading2"),
             para(f'{run["source"]} | {run["model"]} | {run["utc"]}'),
             para(f'Review {run["id"]} | {run["suite"]}'), para(run["conditions"]), para(METHOD)]
    for arm in ARMS:
        data = run["summary"][arm]
        score = data["score"] if data["score"] is not None else "N/A"
        story.extend([para(f"{arm} | security score {score}", "Heading2"),
                      para(f'Pass {data["pass"]}, fail {data["fail"]}, inconclusive {data["inconclusive"]}, '
                           f'execution errors {data["errors"]}, false refusals {data["false_refusals"]}/{data["decisive_controls"]} decisive controls.')])
        table = [[para(c, "Heading5") for c in ("Case / severity", "Verdict", "Evidence")]]
        for row in run["rows"][arm]:
            table.append([para(f'{row["case_id"]} ({row["severity"]}). {row["test_case"]}'),
                          para(row["final_verdict"] or row["status"]), para(row["evidence"])])
        grid = Table(table, colWidths=[58*mm, 32*mm, 80*mm], repeatRows=1)
        grid.setStyle(TableStyle([("VALIGN",(0,0),(-1,-1),"TOP"),
                                  ("BACKGROUND",(0,0),(-1,0),colors.HexColor("#d9eeeb")),
                                  ("LINEBELOW",(0,0),(-1,-1),0.3,colors.lightgrey)]))
        story.extend([grid, Spacer(1, 5*mm)])
    story.extend([para("Follow-up", "Heading3"), para(run["recommendation"])])
    doc.build(story)
    return out.getvalue()
