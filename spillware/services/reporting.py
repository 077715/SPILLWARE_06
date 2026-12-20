"""Module 11: Investigation Reports (PDF via ReportLab and HTML) from actual stored evidence."""

from __future__ import annotations

import html
import io
import sqlite3
from pathlib import Path
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from spillware.services.leakpath import build_leakpath_timeline
from spillware.services.ledger import append_ledger_entry, verify_ledger
from spillware.services.time_integrity import capture_timestamps


def gather_report_evidence(
    conn: sqlite3.Connection,
    owner_id: int,
    target_id: int,
) -> dict[str, Any]:
    """Collect all actual SQLite evidence for a specific owner & monitored target."""
    target = conn.execute(
        """
        SELECT mt.*, u.username AS owner_username, u.full_name AS owner_full_name, u.email AS owner_email
        FROM monitored_targets mt
        JOIN users u ON u.id = mt.owner_id
        WHERE mt.id = ? AND mt.owner_id = ?
        """,
        (target_id, owner_id),
    ).fetchone()
    if target is None:
        raise ValueError("Target not found for owner.")

    versions = [
        dict(r)
        for r in conn.execute(
            "SELECT * FROM file_versions WHERE owner_id = ? AND target_id = ? ORDER BY version_num DESC",
            (owner_id, target_id),
        ).fetchall()
    ]
    timeline = build_leakpath_timeline(conn, owner_id=owner_id, target_id=target_id, limit=150)
    correlations = [
        dict(r)
        for r in conn.execute(
            """
            SELECT cc.*, ud.drive_letter, ud.device_name, ud.volume_label, ud.serial_number
            FROM copytrace_correlations cc
            LEFT JOIN usb_devices ud ON ud.id = cc.usb_device_id
            WHERE cc.owner_id = ? AND cc.source_target_id = ?
            ORDER BY cc.id DESC
            """,
            (owner_id, target_id),
        ).fetchall()
    ]
    usb_devices = [
        dict(r)
        for r in conn.execute(
            "SELECT * FROM usb_devices WHERE owner_id = ? ORDER BY id DESC LIMIT 25",
            (owner_id,),
        ).fetchall()
    ]
    gaps = [
        dict(r)
        for r in conn.execute(
            "SELECT * FROM monitoring_gaps WHERE owner_id = ? ORDER BY id DESC LIMIT 40",
            (owner_id,),
        ).fetchall()
    ]
    time_anomalies = [
        dict(r)
        for r in conn.execute(
            "SELECT * FROM time_integrity_checks WHERE owner_id = ? AND is_anomaly = 1 ORDER BY id DESC LIMIT 25",
            (owner_id,),
        ).fetchall()
    ]
    ledger_status = verify_ledger(conn)

    return {
        "target": dict(target),
        "versions": versions,
        "timeline": timeline,
        "correlations": correlations,
        "usb_devices": usb_devices,
        "gaps": gaps,
        "time_anomalies": time_anomalies,
        "ledger_status": ledger_status,
    }


def _render_html_report(evidence: dict[str, Any], generated_at: str, request_id: int) -> str:
    tgt = evidence["target"]
    esc = html.escape

    version_rows = "".join(
        f"<tr><td>v{v['version_num']}</td><td>{esc(v['change_type'])}</td>"
        f"<td class='mono'>{esc(v['sha256_hash'])}</td>"
        f"<td>{v['file_size']} B</td><td>{esc(v['captured_at'])}</td></tr>"
        for v in evidence["versions"]
    ) or "<tr><td colspan='5'>No SHA-256 versions recorded yet.</td></tr>"

    timeline_rows = "".join(
        f"<tr><td>{esc(item['timestamp'])}</td>"
        f"<td><span class='badge badge-{esc(item['honesty_label'].lower())}'>{esc(item['honesty_label'])}</span></td>"
        f"<td>{esc(item['title'])}</td><td>{esc(item['summary'])}</td></tr>"
        for item in evidence["timeline"]
    ) or "<tr><td colspan='4'>No chronological investigation events recorded.</td></tr>"

    corr_rows = "".join(
        f"<tr><td>{esc(c['source_file_path'])}</td><td>{esc(c['dest_file_path'] or 'N/A')}</td>"
        f"<td>{'YES' if c['hash_match'] else 'NO'}</td>"
        f"<td>{esc(c['honesty_label'])} / {esc(c['confidence_level'])}</td>"
        f"<td>{esc(c['confidence_explanation'])}<br><small>{esc(c['limitations'])}</small></td></tr>"
        for c in evidence["correlations"]
    ) or "<tr><td colspan='5'>No CopyTrace correlations detected for this target.</td></tr>"

    gap_rows = "".join(
        f"<tr><td>{esc(g['gap_type'])}</td><td>{esc(g['started_at'])}</td>"
        f"<td>{esc(g['ended_at'] or 'Ongoing')}</td><td>{esc(g['details'])}</td></tr>"
        for g in evidence["gaps"]
    ) or "<tr><td colspan='4'>No monitoring gaps recorded for this owner.</td></tr>"

    ledger = evidence["ledger_status"]
    ledger_label = "VERIFIED (Intact)" if ledger["valid"] else "INTEGRITY ISSUE DETECTED"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>SPILLWARE Investigation Report #{request_id}</title>
<style>
  body {{ font-family: 'Manrope', system-ui, sans-serif; background:#0b0f11; color:#f4f1ea; margin:0; padding:32px; line-height:1.5; }}
  .wrap {{ max-width:1040px; margin:0 auto; background:#151d21; border:1px solid #253339; border-radius:12px; padding:32px; }}
  h1,h2,h3 {{ color:#f4f1ea; margin-top:24px; }}
  .hdr {{ border-bottom:2px solid #b8ff3b; padding-bottom:16px; margin-bottom:24px; display:flex; justify-content:space-between; align-items:flex-end; }}
  .brand {{ color:#b8ff3b; font-weight:700; letter-spacing:1.5px; font-size:13px; }}
  .meta {{ font-size:13px; color:#9aa5ad; }}
  table {{ width:100%; border-collapse:collapse; margin-top:10px; font-size:13px; }}
  th,td {{ border:1px solid #253339; padding:8px 10px; text-align:left; vertical-align:top; }}
  th {{ background:#0f3a40; color:#f4f1ea; }}
  .mono {{ font-family: 'Manrope', system-ui, sans-serif; font-size:11.5px; word-break:break-all; }}
  .badge {{ padding:2px 8px; border-radius:999px; font-size:11px; font-weight:600; }}
  .badge-observed {{ background:#0c4a6e; color:#7dd3fc; }}
  .badge-correlated {{ background:#1f3b1f; color:#b8ff3b; }}
  .badge-possible {{ background:#451a03; color:#fcd34d; }}
  .badge-confirmed {{ background:#4a1d10; color:#ff9a6c; }}
  .notice {{ background:#11171a; border-left:4px solid #ff6b2c; padding:12px 16px; margin:16px 0; font-size:13px; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="hdr">
    <div>
      <div class="brand">SPILLWARE // DIGITAL FORENSIC INVESTIGATION REPORT</div>
      <h1 style="margin:4px 0 0 0;">Report #{request_id}: {esc(Path(tgt['target_path']).name or tgt['target_path'])}</h1>
    </div>
    <div class="meta">Generated (UTC): {esc(generated_at)}</div>
  </div>

  <div class="notice">
    <strong>Evidence Integrity &amp; Limitations:</strong> This report is generated strictly from stored SPILLWARE SQLite records.
    Evidence Honesty Labels distinguish directly observed events from correlated patterns and inferred risks.
    Hash matches and temporal correlations do not by themselves prove malicious copying or intent.
  </div>

  <h2>1. Target &amp; File Owner Information</h2>
  <table>
    <tr><th>Owner</th><td>{esc(tgt['owner_full_name'])} ({esc(tgt['owner_username'])}) &lt;{esc(tgt['owner_email'])}&gt;</td></tr>
    <tr><th>Target Path</th><td class="mono">{esc(tgt['target_path'])} ({esc(tgt['target_type'])})</td></tr>
    <tr><th>Evidence Ledger Status</th><td><strong>{esc(ledger_label)}</strong> — {ledger['verified_records']}/{ledger['total_records']} records verified ({esc(ledger['nature_note'])})</td></tr>
  </table>

  <h2>2. File Integrity &amp; SHA-256 Version History</h2>
  <table>
    <thead><tr><th>Version</th><th>Type</th><th>SHA-256 Digest</th><th>Size</th><th>Captured (UTC)</th></tr></thead>
    <tbody>{version_rows}</tbody>
  </table>

  <h2>3. CopyTrace, USB &amp; Explainable Confidence Findings</h2>
  <table>
    <thead><tr><th>Source</th><th>Destination</th><th>Hash Match</th><th>Classification</th><th>Explanation &amp; Limitations</th></tr></thead>
    <tbody>{corr_rows}</tbody>
  </table>

  <h2>4. LeakPath Chronological Timeline</h2>
  <table>
    <thead><tr><th>Timestamp (UTC)</th><th>Honesty Label</th><th>Event</th><th>Summary</th></tr></thead>
    <tbody>{timeline_rows}</tbody>
  </table>

  <h2>5. Monitoring Gaps &amp; Time Integrity Limitations</h2>
  <p class="meta">Time Integrity Anomalies Detected: {len(evidence['time_anomalies'])}</p>
  <table>
    <thead><tr><th>Gap Type</th><th>Started (UTC)</th><th>Ended (UTC)</th><th>Details</th></tr></thead>
    <tbody>{gap_rows}</tbody>
  </table>
</div>
</body>
</html>"""


def _build_pdf_report(pdf_path: Path | io.BytesIO, evidence: dict[str, Any], generated_at: str, request_id: int) -> None:
    tgt = evidence["target"]
    if isinstance(pdf_path, Path):
        pdf_path.parent.mkdir(parents=True, exist_ok=True)
    target = str(pdf_path) if isinstance(pdf_path, Path) else pdf_path
    doc = SimpleDocTemplate(
        target,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
        title=f"SPILLWARE Investigation Report #{request_id}",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "SwTitle", parent=styles["Heading1"], fontSize=16, textColor=colors.HexColor("#0f3a40"), spaceAfter=4
    )
    h2_style = ParagraphStyle(
        "SwH2", parent=styles["Heading2"], fontSize=12, textColor=colors.HexColor("#092327"), spaceBefore=10, spaceAfter=4
    )
    body_style = ParagraphStyle("SwBody", parent=styles["Normal"], fontSize=9, leading=12)
    mono_style = ParagraphStyle("SwMono", parent=styles["Normal"], fontName="Courier", fontSize=7.5, leading=9.5)

    story: list[Any] = [
        Paragraph(f"SPILLWARE Investigation Report #{request_id}", title_style),
        Paragraph(
            f"Generated (UTC): {html.escape(generated_at)} | Owner: {html.escape(tgt['owner_full_name'])} "
            f"({html.escape(tgt['owner_username'])})",
            body_style,
        ),
        Paragraph(f"Monitored Target ({html.escape(tgt['target_type'])}): {html.escape(tgt['target_path'])}", mono_style),
        Spacer(1, 6),
        Paragraph(
            "<b>Forensic Disclaimer:</b> Findings are compiled exclusively from stored SQLite evidence. "
            "Observed events, correlations, and confidence assessments do not establish malicious intent. "
            "Hash-chain verification is tamper-evident, not tamper-proof.",
            body_style,
        ),
    ]

    # Ledger Summary
    ledger = evidence["ledger_status"]
    story.append(Paragraph("1. Evidence Ledger Verification", h2_style))
    story.append(
        Paragraph(
            f"Ledger Status: <b>{'VERIFIED' if ledger['valid'] else 'ISSUES DETECTED'}</b> "
            f"({ledger['verified_records']}/{ledger['total_records']} entries valid, "
            f"{ledger['checkpoint_count']} checkpoints).",
            body_style,
        )
    )

    # SHA-256 Versions
    story.append(Paragraph("2. File Integrity & SHA-256 Version History", h2_style))
    ver_data = [["Ver", "Type", "SHA-256", "Size (B)", "Captured (UTC)"]]
    for v in evidence["versions"][:30]:
        ver_data.append([
            f"v{v['version_num']}",
            v["change_type"],
            Paragraph(v["sha256_hash"], mono_style),
            str(v["file_size"]),
            v["captured_at"][:19],
        ])
    if len(ver_data) == 1:
        ver_data.append(["-", "-", "No SHA-256 versions recorded", "-", "-"])
    ver_table = Table(ver_data, colWidths=[14 * mm, 20 * mm, 84 * mm, 20 * mm, 38 * mm])
    ver_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f3a40")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story.append(ver_table)

    # CopyTrace & Confidence
    story.append(Paragraph("3. CopyTrace, USB & Explainable Confidence", h2_style))
    if evidence["correlations"]:
        ct_data = [["Destination", "Match", "Label / Conf", "Explanation & Limitations"]]
        for c in evidence["correlations"][:20]:
            ct_data.append([
                Paragraph(html.escape(c["dest_file_path"] or "N/A"), mono_style),
                "Yes" if c["hash_match"] else "No",
                f"{c['honesty_label']}\n({c['confidence_level']})",
                Paragraph(
                    f"{html.escape(c['confidence_explanation'])}<br/><i>{html.escape(c['limitations'])}</i>",
                    body_style,
                ),
            ])
        ct_table = Table(ct_data, colWidths=[45 * mm, 14 * mm, 28 * mm, 89 * mm])
        ct_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f3a40")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        story.append(ct_table)
    else:
        story.append(Paragraph("No CopyTrace correlations recorded for this target.", body_style))

    # LeakPath Timeline
    story.append(Paragraph("4. LeakPath Chronological Timeline", h2_style))
    tl_data = [["Timestamp (UTC)", "Label", "Event", "Summary"]]
    for item in evidence["timeline"][:40]:
        tl_data.append([
            item["timestamp"][:19],
            item["honesty_label"],
            item["title"],
            Paragraph(html.escape(item["summary"]), body_style),
        ])
    if len(tl_data) == 1:
        tl_data.append(["-", "-", "-", "No chronological events recorded."])
    tl_table = Table(tl_data, colWidths=[34 * mm, 22 * mm, 36 * mm, 84 * mm])
    tl_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f3a40")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story.append(tl_table)

    # Monitoring Gaps & Time Integrity
    story.append(Paragraph("5. Monitoring Gaps & Time Integrity", h2_style))
    story.append(
        Paragraph(f"Recorded Time Integrity Anomalies: {len(evidence['time_anomalies'])}", body_style)
    )
    if evidence["gaps"]:
        gap_data = [["Type", "Started (UTC)", "Ended (UTC)", "Details"]]
        for g in evidence["gaps"][:20]:
            gap_data.append([
                g["gap_type"],
                g["started_at"][:19],
                (g["ended_at"] or "Ongoing")[:19],
                Paragraph(html.escape(g["details"]), body_style),
            ])
        gap_table = Table(gap_data, colWidths=[30 * mm, 35 * mm, 35 * mm, 76 * mm])
        gap_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f3a40")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        story.append(gap_table)
    else:
        story.append(Paragraph("No monitoring gaps recorded.", body_style))

    doc.build(story)


def create_and_generate_report(
    conn: sqlite3.Connection,
    reports_dir: Path,
    owner_id: int,
    target_id: int,
    report_format: str = "both",
) -> dict[str, Any]:
    """
    Simple report workflow:
    1. Store report request in SQLite (status = 'requested')
    2. Transition to 'generating'
    3. Generate PDF and/or HTML from real SQLite evidence
    4. Mark 'generated' (or 'failed') and log to evidence ledger
    """
    if report_format not in ("pdf", "html", "both"):
        report_format = "both"

    target = conn.execute(
        "SELECT id, target_path FROM monitored_targets WHERE id = ? AND owner_id = ?",
        (target_id, owner_id),
    ).fetchone()
    if target is None:
        raise ValueError("Selected target does not belong to this owner.")

    requested_at, mono_ns = capture_timestamps()
    cur = conn.execute(
        """
        INSERT INTO report_requests (
            owner_id, target_id, file_path, report_format, status, requested_at
        ) VALUES (?, ?, ?, ?, 'requested', ?)
        """,
        (owner_id, target_id, target["target_path"], report_format, requested_at),
    )
    req_id = int(cur.lastrowid)

    conn.execute("UPDATE report_requests SET status = 'generating' WHERE id = ?", (req_id,))

    try:
        evidence = gather_report_evidence(conn, owner_id, target_id)
        generated_at, gen_mono = capture_timestamps()
        reports_dir.mkdir(parents=True, exist_ok=True)

        pdf_name = None
        html_name = None
        if report_format in ("pdf", "both"):
            pdf_name = f"spillware_report_{req_id}_owner_{owner_id}.pdf"
            _build_pdf_report(reports_dir / pdf_name, evidence, generated_at, req_id)
        if report_format in ("html", "both"):
            html_name = f"spillware_report_{req_id}_owner_{owner_id}.html"
            html_content = _render_html_report(evidence, generated_at, req_id)
            (reports_dir / html_name).write_text(html_content, encoding="utf-8")

        conn.execute(
            """
            UPDATE report_requests
            SET status = 'generated', pdf_filename = ?, html_filename = ?, generated_at = ?
            WHERE id = ?
            """,
            (pdf_name, html_name, generated_at, req_id),
        )
        append_ledger_entry(
            conn,
            owner_id=owner_id,
            record_type="report_generated",
            record_ref_id=req_id,
            payload={
                "report_request_id": req_id,
                "target_id": target_id,
                "report_format": report_format,
                "pdf_filename": pdf_name,
                "html_filename": html_name,
            },
            wall_timestamp=generated_at,
            mono_ns=gen_mono,
        )
    except Exception as exc:
        conn.execute(
            "UPDATE report_requests SET status = 'failed', error_message = ? WHERE id = ?",
            (str(exc), req_id),
        )

    row = conn.execute("SELECT * FROM report_requests WHERE id = ?", (req_id,)).fetchone()
    return dict(row)


def build_report_download_bytes(
    conn: Any,
    reports_dir: Path,
    report_row: dict[str, Any],
    fmt: str,
) -> tuple[bytes, str, str]:
    """
    Return (payload_bytes, filename, mimetype) for a generated report.
    Reads cached disk file when present, and seamlessly regenerates from
    persistent DB evidence if ephemeral cloud storage was cleared.
    """
    req_id = int(report_row["id"])
    owner_id = int(report_row["owner_id"])
    target_id = int(report_row["target_id"])
    filename = report_row["pdf_filename"] if fmt == "pdf" else report_row["html_filename"]
    if not filename:
        raise FileNotFoundError("Requested format was not generated for this report.")

    disk_path = reports_dir / filename
    mimetype = "application/pdf" if fmt == "pdf" else "text/html; charset=utf-8"
    if disk_path.exists():
        return disk_path.read_bytes(), filename, mimetype

    evidence = gather_report_evidence(conn, owner_id, target_id)
    generated_at = report_row.get("generated_at") or capture_timestamps()[0]
    if fmt == "html":
        html_bytes = _render_html_report(evidence, generated_at, req_id).encode("utf-8")
        return html_bytes, filename, mimetype

    buf = io.BytesIO()
    _build_pdf_report(buf, evidence, generated_at, req_id)
    return buf.getvalue(), filename, mimetype
