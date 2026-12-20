"""Read-only Interactive Demo Mode (/demo) for public visitors without a Windows Agent."""

from __future__ import annotations

import io
from flask import Blueprint, abort, render_template, send_file

from spillware.services.demo_seed import get_demo_bundle
from spillware.services.reporting import _build_pdf_report, _render_html_report

demo_bp = Blueprint("demo", __name__, url_prefix="/demo")


@demo_bp.route("", methods=["GET"])
@demo_bp.route("/", methods=["GET"])
def demo_dashboard():
    bundle = get_demo_bundle()
    return render_template("demo/dashboard.html", demo=bundle)


@demo_bp.route("/report/<fmt>", methods=["GET"])
def demo_report_download(fmt: str):
    if fmt not in ("pdf", "html"):
        abort(400)
    bundle = get_demo_bundle()
    evidence = bundle["evidence_for_report"]
    generated_at = "2026-12-18T14:30:00+00:00"
    if fmt == "html":
        html_bytes = _render_html_report(evidence, generated_at, 9001).encode("utf-8")
        return send_file(
            io.BytesIO(html_bytes),
            mimetype="text/html; charset=utf-8",
            as_attachment=True,
            download_name="spillware_demo_report.html",
        )

    buf = io.BytesIO()
    _build_pdf_report(buf, evidence, generated_at, 9001)
    return send_file(
        io.BytesIO(buf.getvalue()),
        mimetype="application/pdf",
        as_attachment=True,
        download_name="spillware_demo_report.pdf",
    )
