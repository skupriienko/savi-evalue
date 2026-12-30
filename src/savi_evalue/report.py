"""Stark monochrome (#000000/#FFFFFF) ASCII, SVG, and HTML scientific study certificate renderer."""

from __future__ import annotations

import html
from collections.abc import Mapping
from typing import Any


def _collect_rows(result: Mapping[str, Any]) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = [
        ("VERDICT", str(result.get("verdict", "BLACK"))),
        ("REASON_CODE", str(result.get("reason_code", "UNKNOWN"))),
    ]
    if "study_id" in result:
        rows.append(("STUDY_ID", str(result["study_id"])))
    if isinstance(result.get("final_wealth"), Mapping):
        rows.append(("VILLE_WEALTH", str(result["final_wealth"].get("value", "0/1"))))
        rows.append(("THRESHOLD", str(result.get("threshold", ""))))
        rows.append(("SHORTFALL", str(result.get("wealth_shortfall", "0/1"))))
    if "rejected_count" in result:
        rows.append(("EBH_DISCOVERIES", str(result["rejected_count"])))
    if isinstance(result.get("causal_evalue"), Mapping):
        ce = result["causal_evalue"]
        rows.append(("CAUSAL_EVALUE_CI_FLOOR", str(ce.get("ci_evalue_floor", "1/1"))))
        rows.append(("C_MAX_CEILING", str(result.get("c_max", ""))))
    if "tost_equivalent" in result:
        rows.append(("TOST_EQUIVALENT", str(result["tost_equivalent"])))
        rows.append(("SCHMITT_LATCHED", str(result.get("latched", False))))
    if isinstance(result.get("planes"), Mapping):
        for plane_name in sorted(result["planes"]):
            p_res = result["planes"][plane_name]
            p_verdict = p_res.get("verdict", "BLACK")
            p_reason = p_res.get("reason_code", "")
            rows.append((f"PLANE:{plane_name}", f"{p_verdict} ({p_reason})"))
    rows.append(("RECEIPT_SHA256", str(result.get("receipt_sha256", ""))))
    return rows


def render_ascii_report(result: Mapping[str, Any]) -> str:
    """Render a deterministic monochrome ASCII box certificate."""
    rows = _collect_rows(result)
    border = "+" + ("-" * 76) + "+"
    lines = [
        border,
        "| SAVI-EVALUE EXACT-RATIONAL SCIENTIFIC INFERENCE CERTIFICATE                |",
        border,
    ]
    for key, val in rows:
        cell = f" {key:<24} : {val}"
        if len(cell) > 76:
            cell = cell[:73] + "..."
        lines.append(f"|{cell:<76}|")
    lines.append(border)
    return "\n".join(lines)


def render_svg_certificate(result: Mapping[str, Any]) -> str:
    """Render a deterministic monochrome (#000000 / #FFFFFF only) SVG certificate."""
    verdict = str(result.get("verdict", "BLACK"))
    rows = _collect_rows(result)
    height = 110 + len(rows) * 26
    banner_bg = "#FFFFFF" if verdict == "WHITE" else "#000000"
    banner_fg = "#000000" if verdict == "WHITE" else "#FFFFFF"

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="760" height="{height}" '
        f'viewBox="0 0 760 {height}">',
        '<rect x="0" y="0" width="760" height="100%" fill="#FFFFFF" '
        'stroke="#000000" stroke-width="4"/>',
        f'<rect x="12" y="12" width="736" height="54" fill="{banner_bg}" '
        'stroke="#000000" stroke-width="2"/>',
        f'<text x="24" y="45" fill="{banner_fg}" font-family="monospace" '
        f'font-size="16" font-weight="bold">'
        f"SAVI-EVALUE CERTIFICATE :: VERDICT = {html.escape(verdict)}</text>",
    ]
    y_pos = 96
    for key, val in rows:
        text_line = html.escape(f"{key}: {val}")
        parts.append(
            f'<text x="24" y="{y_pos}" fill="#000000" font-family="monospace" '
            f'font-size="13">{text_line}</text>'
        )
        y_pos += 26
    parts.append("</svg>")
    return "\n".join(parts)


def render_html_certificate(result: Mapping[str, Any]) -> str:
    """Render a self-contained monochrome (#000000 / #FFFFFF only) HTML5 certificate."""
    svg = render_svg_certificate(result)
    rows = _collect_rows(result)
    tr_html = "\n".join(
        f"<tr><th>{html.escape(k)}</th><td>{html.escape(v)}</td></tr>" for k, v in rows
    )
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        "<title>savi-evalue Certificate</title>\n"
        "<style>\n"
        "body{background:#FFFFFF;color:#000000;font-family:monospace;margin:24px;}\n"
        "table{border-collapse:collapse;width:760px;margin-top:16px;border:2px solid #000000;}\n"
        "th,td{border:1px solid #000000;padding:6px 10px;text-align:left;}\n"
        "th{background:#000000;color:#FFFFFF;width:240px;}\n"
        "</style>\n"
        "</head>\n"
        "<body>\n"
        f"{svg}\n"
        f"<table>\n{tr_html}\n</table>\n"
        "</body>\n"
        "</html>"
    )
