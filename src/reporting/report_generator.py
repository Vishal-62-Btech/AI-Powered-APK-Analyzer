"""
Module: src.reporting.report_generator
Implements 2-level downloadable APK Security Reports in PDF and HTML formats.

Structure:
Page 1 / Summary:
- Quick Summary (🟢 LIKELY SAFE / 🟡 NEEDS CAUTION / 🔴 HIGH RISK)
- Malware Likelihood & Model Confidence
- VirusTotal External Reputation
- In Simple Words
- Key Recommendation

Detailed & Technical Sections:
- APK Information (with wrapped SHA-256 & scan timestamp)
- Security Result & Feature Contract Telemetry
- Smart Permission Analysis (High, Medium, Low, Context-dependent, Suspicious combinations)
- What We Found (Observed capabilities in plain English)
- AI Explanation (Structured Why?, What does this mean?, What should I do?)
- Technical Analysis (SHAP attribution table, model telemetry)
"""

import os
import io
import datetime
from typing import Dict, Any, Optional

from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable, KeepTogether
)


def _resolve_verdict(analysis_data: Dict[str, Any]):
    verdict_level = analysis_data.get("verdict_level")
    if not verdict_level:
        pred = analysis_data.get("prediction", "")
        risk_pct = analysis_data.get("malware_likelihood_percentage", analysis_data.get("risk_score_percentage", 0))
        if pred == "MALICIOUS" or risk_pct >= 50:
            verdict_level = "HIGH_RISK"
        elif risk_pct >= 35:
            verdict_level = "NEEDS_CAUTION"
        else:
            verdict_level = "LIKELY_SAFE"

    verdict_title = analysis_data.get("verdict_title")
    if not verdict_title:
        if verdict_level == "HIGH_RISK":
            verdict_title = "HIGH RISK — Potential Security Threat"
        elif verdict_level == "NEEDS_CAUTION":
            verdict_title = "NEEDS CAUTION — Review Capabilities Before Installing"
        else:
            verdict_title = "LIKELY SAFE — No Known Threat Indicators Found"

    return verdict_level, verdict_title


def generate_html_report(analysis_data: Dict[str, Any]) -> str:
    """
    Generates a standalone, beautifully styled HTML security check report.
    """
    verdict_level, verdict_title = _resolve_verdict(analysis_data)
    malware_pct = analysis_data.get("malware_likelihood_percentage", analysis_data.get("risk_score_percentage", 0))
    confidence_pct = analysis_data.get("model_confidence_percentage", 100 - malware_pct if verdict_level != "HIGH_RISK" else malware_pct)
    
    meta = analysis_data.get("apk_metadata", {})
    ai_exp = analysis_data.get("ai_explanation", {})
    perm_res = analysis_data.get("permission_analysis", {})
    perm_sum = perm_res.get("summary", {})
    perm_list = perm_res.get("permissions_detail", [])
    compound_risks = perm_res.get("compound_risks", []) or perm_res.get("suspicious_combinations", [])
    context_notes = perm_res.get("context_notes", [])
    shap_factors = analysis_data.get("top_risk_factors", [])
    vt_data = analysis_data.get("virustotal", {})

    if verdict_level == "HIGH_RISK":
        primary_color = "#ef4444"
        bg_banner = "#fef2f2"
        border_banner = "#fecaca"
        status_icon = "🔴"
    elif verdict_level == "NEEDS_CAUTION":
        primary_color = "#d97706"
        bg_banner = "#fffbeb"
        border_banner = "#fde68a"
        status_icon = "🟡"
    else:
        primary_color = "#10b981"
        bg_banner = "#f0fdf4"
        border_banner = "#bbf7d0"
        status_icon = "🟢"

    # VirusTotal Display
    vt_status = vt_data.get("status", "api_key_missing")
    vt_ratio = vt_data.get("detection_ratio", "N/A")
    vt_malicious = vt_data.get("malicious_count", 0)
    vt_total = vt_data.get("total_engines", 0)
    vt_msg = vt_data.get("status_message", "Reputation check not performed or API key not configured.")
    vt_link = vt_data.get("permalink", "")
    
    if vt_status == "completed":
        if vt_malicious > 0:
            vt_color = "#ef4444"
            vt_badge = f"⚠️ {vt_malicious} / {vt_total} Engines Flagged Malicious"
        else:
            vt_color = "#10b981"
            vt_badge = f"✓ 0 / {vt_total} Engines Clean"
    elif vt_status == "not_found":
        vt_color = "#64748b"
        vt_badge = "ℹ️ Not Found in VirusTotal"
    elif vt_status == "api_key_missing":
        vt_color = "#64748b"
        vt_badge = "⚙️ API Key Not Configured"
    else:
        vt_color = "#d97706"
        vt_badge = f"⚠️ {vt_status.replace('_', ' ').title()}"

    # What We Found Bullets
    what_found_items = "".join([f"<li style='margin-bottom: 0.4rem;'>{item}</li>" for item in ai_exp.get("what_we_found", [])])

    # Suspicious combinations
    combinations_html = ""
    if compound_risks:
        comb_items = ""
        for c in compound_risks:
            comb_items += f"""
            <div style="background: #fff; border: 1px solid #fed7aa; padding: 0.75rem 1rem; border-radius: 8px; margin-bottom: 0.5rem;">
                <div style="font-weight: 700; color: #ea580c; font-size: 0.88rem;">⚠️ {c.get('name')}</div>
                <div style="font-size: 0.82rem; color: #334155; margin-top: 2px;">{c.get('description')}</div>
            </div>
            """
        combinations_html = f"""
        <div style="background: #fff7ed; border: 1px solid #fdba74; border-radius: 10px; padding: 1rem; margin-top: 1rem; margin-bottom: 1.5rem;">
            <div style="font-weight: 800; color: #9a3412; font-size: 0.95rem; margin-bottom: 0.5rem;">Potentially Suspicious Permission Combinations</div>
            {comb_items}
        </div>
        """

    # Context notes
    context_notes_html = ""
    if context_notes:
        notes_text = "".join([f"<p style='margin: 0.3rem 0; font-size: 0.85rem; color: #0369a1;'>{n}</p>" for n in context_notes])
        context_notes_html = f"""
        <div style="background: #f0f9ff; border: 1px solid #bae6fd; border-radius: 8px; padding: 0.75rem 1rem; margin-bottom: 1rem;">
            <div style="font-weight: 700; color: #0284c7; font-size: 0.88rem; margin-bottom: 0.25rem;">Application Context Observation</div>
            {notes_text}
        </div>
        """

    # Permissions rows
    perm_rows = ""
    for p in perm_list[:30]:
        smart_cat = p.get("smart_category", "Medium Risk")
        cat_badge_color = {
            "High Risk": "#ef4444",
            "Medium Risk": "#f97316",
            "Low Risk": "#10b981",
            "Context-dependent": "#0284c7",
            "Unclassified": "#64748b"
        }.get(smart_cat, "#64748b")
        
        perm_rows += f"""
        <tr>
            <td style="font-family: monospace; font-size: 0.85rem; font-weight: 600;">{p.get('short_name', p.get('name'))}</td>
            <td style="text-align: center;"><span style="background: {cat_badge_color}; color: #fff; padding: 2px 8px; border-radius: 9999px; font-size: 0.72rem; font-weight: bold; white-space: nowrap;">{smart_cat}</span></td>
            <td style="font-size: 0.85rem; color: #475569;">{p.get('explanation', '')}</td>
        </tr>
        """

    # SHAP technical rows
    shap_rows = ""
    if shap_factors:
        for idx, rf in enumerate(shap_factors[:10], start=1):
            feat = rf.get("feature", "N/A")
            impact = rf.get("shap_impact", 0.0)
            val = rf.get("value", 0.0)
            shap_rows += f"""
            <tr>
                <td style="font-weight: bold; width: 40px;">#{idx}</td>
                <td style="font-family: monospace; color: #1e293b;">{feat} (value: {val:.1f})</td>
                <td style="color: #ef4444; font-weight: bold; font-family: monospace;">+{impact:.4f}</td>
            </tr>
            """
    else:
        shap_rows = "<tr><td colspan='3' style='text-align:center; color:#64748b;'>No active high-risk static factors detected.</td></tr>"

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>APKDefender | Security Report - {analysis_data.get('filename', 'apk_report')}</title>
    <style>
        body {{
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
            line-height: 1.6;
            color: #1e293b;
            background: #f8fafc;
            margin: 0;
            padding: 2rem 1rem;
        }}
        .report-container {{
            max-width: 900px;
            margin: 0 auto;
            background: #ffffff;
            padding: 2.5rem;
            border-radius: 16px;
            box-shadow: 0 4px 20px rgba(0,0,0,0.06);
            border: 1px solid #e2e8f0;
        }}
        .header-bar {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            border-bottom: 2px solid #e2e8f0;
            padding-bottom: 1.25rem;
            margin-bottom: 1.5rem;
        }}
        .header-logo {{ font-size: 1.5rem; font-weight: 800; color: #0f172a; }}
        .header-meta {{ text-align: right; font-size: 0.82rem; color: #64748b; }}
        .verdict-banner {{
            background: {bg_banner};
            border: 2px solid {border_banner};
            border-radius: 14px;
            padding: 1.5rem 2rem;
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 1.5rem;
        }}
        .verdict-title {{ font-size: 1.5rem; font-weight: 800; color: {primary_color}; }}
        .risk-badge {{ font-size: 2.5rem; font-weight: 800; color: {primary_color}; font-family: monospace; }}
        h2 {{
            font-size: 1.15rem;
            font-weight: 700;
            color: #0f172a;
            border-bottom: 1px solid #e2e8f0;
            padding-bottom: 0.4rem;
            margin-top: 1.75rem;
            margin-bottom: 0.9rem;
        }}
        .grid-2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 1.25rem; margin-bottom: 1.25rem; }}
        .data-card {{ background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 10px; padding: 1.15rem; }}
        .meta-row {{ display: flex; justify-content: space-between; padding: 0.4rem 0; border-bottom: 1px solid #edf2f7; font-size: 0.88rem; }}
        .meta-row:last-child {{ border-bottom: none; }}
        .meta-label {{ color: #64748b; }}
        .meta-value {{ font-weight: 600; font-family: monospace; color: #0f172a; word-break: break-all; }}
        table {{ width: 100%; border-collapse: collapse; font-size: 0.88rem; margin-top: 0.5rem; }}
        th, td {{ padding: 0.75rem 0.6rem; border-bottom: 1px solid #e2e8f0; text-align: left; }}
        th {{ background: #f8fafc; color: #475569; font-weight: 700; font-size: 0.75rem; text-transform: uppercase; }}
        .callout-box {{ background: #f8fafc; border-left: 4px solid #3b82f6; padding: 1rem 1.25rem; border-radius: 8px; margin-bottom: 1.25rem; }}
        .pill {{ display: inline-block; padding: 3px 10px; border-radius: 9999px; font-size: 0.78rem; font-weight: 700; }}
        @media print {{
            body {{ background: #fff; padding: 0; }}
            .report-container {{ box-shadow: none; border: none; padding: 0; }}
            .no-print {{ display: none; }}
        }}
    </style>
</head>
<body>
    <div class="report-container">
        <!-- Header -->
        <div class="header-bar">
            <div>
                <div class="header-logo">APKDefender 2.0 — Security Check Report</div>
                <div style="font-size: 0.85rem; color: #64748b;">AI-Powered Android APK Security & Malware Analysis</div>
            </div>
            <div class="header-meta">
                <div>Scan Date: {datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</div>
                <div>Report ID: {analysis_data.get('report_id', 'N/A')}</div>
            </div>
        </div>

        <!-- 1. Quick Summary Banner -->
        <div class="verdict-banner">
            <div>
                <div style="font-size: 0.8rem; color: #64748b; text-transform: uppercase; font-weight: 700;">Machine Learning Assessment</div>
                <div class="verdict-title">{status_icon} {verdict_title}</div>
                <div style="color: #475569; font-size: 0.9rem; margin-top: 4px;">Model Confidence: {confidence_pct}% | Feature Coverage: {analysis_data.get('feature_coverage_percentage', 100.0)}%</div>
            </div>
            <div style="text-align: right;">
                <div style="font-size: 0.8rem; color: #64748b; text-transform: uppercase;">Malware Likelihood</div>
                <div class="risk-badge">{malware_pct}%</div>
            </div>
        </div>

        <!-- VirusTotal External Reputation Card -->
        <div class="data-card" style="margin-bottom: 1.25rem; border-left: 4px solid {vt_color};">
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.5rem;">
                <div style="font-weight: 800; font-size: 0.95rem; color: #0f172a;">VirusTotal External Reputation</div>
                <span class="pill" style="background: {vt_color}22; color: {vt_color}; border: 1px solid {vt_color}55;">{vt_badge}</span>
            </div>
            <div style="font-size: 0.88rem; color: #475569;">{vt_msg}</div>
            {f'<div style="margin-top: 0.4rem; font-size: 0.82rem;"><a href="{vt_link}" target="_blank" style="color: #2563eb; text-decoration: underline;">View full report on VirusTotal ↗</a></div>' if vt_link else ''}
        </div>

        <!-- In Simple Words -->
        <div class="callout-box">
            <h4 style="margin: 0 0 0.4rem 0; font-size: 0.95rem; color: #0f172a;">In Simple Words:</h4>
            <p style="margin: 0; font-size: 0.92rem; color: #334155;">
                {ai_exp.get('why', 'No assessment summary available.')}
            </p>
        </div>

        <!-- 2. What We Found -->
        <h2>2. Key Findings & Detected Capabilities</h2>
        <ul style="padding-left: 1.25rem; font-size: 0.9rem; color: #334155;">
            {what_found_items}
        </ul>

        <!-- 3. Recommendation -->
        <h2>3. Actionable Recommendation</h2>
        <div style="background: {bg_banner}; border: 1px solid {border_banner}; border-radius: 8px; padding: 1rem 1.25rem; font-size: 0.92rem; color: #1e293b; font-weight: 500;">
            {ai_exp.get('what_should_i_do', 'Review application source before installation.')}
        </div>

        <!-- 4. APK Information & Security Result -->
        <h2>4. Application Metadata & Model Results</h2>
        <div class="grid-2">
            <div class="data-card">
                <div class="meta-row"><span class="meta-label">Filename</span><span class="meta-value">{analysis_data.get('filename', 'N/A')}</span></div>
                <div class="meta-row"><span class="meta-label">Package Name</span><span class="meta-value">{meta.get('package_name', 'N/A')}</span></div>
                <div class="meta-row"><span class="meta-label">App Name</span><span class="meta-value">{meta.get('app_name', 'N/A')}</span></div>
                <div class="meta-row"><span class="meta-label">Version</span><span class="meta-value">{meta.get('version_name', '1.0')} ({meta.get('version_code', 1)})</span></div>
                <div class="meta-row"><span class="meta-label">APK Size</span><span class="meta-value">{meta.get('file_size_human', 'N/A')}</span></div>
                <div class="meta-row"><span class="meta-label">SHA-256</span><span class="meta-value" style="font-size: 0.72rem;">{meta.get('sha256', 'N/A')}</span></div>
            </div>
            <div class="data-card">
                <div class="meta-row"><span class="meta-label">ML Prediction</span><span class="meta-value" style="color: {primary_color};">{analysis_data.get('prediction', 'UNKNOWN')}</span></div>
                <div class="meta-row"><span class="meta-label">Malware Likelihood</span><span class="meta-value">{malware_pct}%</span></div>
                <div class="meta-row"><span class="meta-label">Model Confidence</span><span class="meta-value">{confidence_pct}%</span></div>
                <div class="meta-row"><span class="meta-label">Feature Coverage</span><span class="meta-value">{analysis_data.get('feature_coverage_percentage', 100.0)}%</span></div>
                <div class="meta-row"><span class="meta-label">Contract Status</span><span class="meta-value">{analysis_data.get('compatibility_level', 'HIGH')}</span></div>
                <div class="meta-row"><span class="meta-label">Decision Threshold</span><span class="meta-value">{analysis_data.get('threshold', 0.50)}</span></div>
            </div>
        </div>

        <!-- 5. Smart Permissions Section -->
        <h2>5. Smart Permission Analysis (Total: {perm_sum.get('total', 0)})</h2>
        <div style="display: flex; gap: 0.5rem; flex-wrap: wrap; margin-bottom: 0.75rem;">
            <span class="pill" style="background: #fee2e2; color: #b91c1c;">High Risk: {perm_sum.get('high_risk_count', perm_sum.get('critical_count', 0) + perm_sum.get('high_count', 0))}</span>
            <span class="pill" style="background: #ffedd5; color: #c2410c;">Medium Risk: {perm_sum.get('medium_risk_count', perm_sum.get('medium_count', 0))}</span>
            <span class="pill" style="background: #dcfce7; color: #15803d;">Low Risk: {perm_sum.get('low_risk_count', perm_sum.get('low_count', 0))}</span>
            <span class="pill" style="background: #e0f2fe; color: #0369a1;">Context-dependent: {perm_sum.get('context_dependent_count', 0)}</span>
            <span class="pill" style="background: #f1f5f9; color: #475569;">Unclassified: {perm_sum.get('unclassified_count', 0)}</span>
        </div>

        {context_notes_html}
        {combinations_html}

        <table>
            <thead>
                <tr>
                    <th>Permission</th>
                    <th style="text-align: center;">Smart Category</th>
                    <th>Plain Explanation</th>
                </tr>
            </thead>
            <tbody>
                {perm_rows}
            </tbody>
        </table>

        <!-- 6. Technical Analysis (Collapsible / Advanced) -->
        <h2>6. Explainable AI Telemetry (For Cybersecurity Analysts)</h2>
        <div class="data-card" style="margin-bottom: 1rem;">
            <div class="meta-row"><span class="meta-label">Classifier Engine</span><span class="meta-value">{analysis_data.get('model_name', 'Extra Trees Classifier')}</span></div>
            <div class="meta-row"><span class="meta-label">Features Evaluated</span><span class="meta-value">{analysis_data.get('features_used', 200)} static attributes</span></div>
            <div class="meta-row"><span class="meta-label">Signature Status</span><span class="meta-value">{'Valid' if meta.get('is_signed', True) else 'Unsigned / Invalid'}</span></div>
        </div>

        <table>
            <thead>
                <tr>
                    <th>Rank</th>
                    <th>Feature Name & Value</th>
                    <th>SHAP Contribution</th>
                </tr>
            </thead>
            <tbody>
                {shap_rows}
            </tbody>
        </table>
    </div>
</body>
</html>
"""
    return html


def generate_pdf_report(analysis_data: Dict[str, Any], output_path: Optional[str] = None) -> bytes:
    """
    Compiles an executive, multi-page PDF security check report using ReportLab.
    Ensures proper margins, text wrapping for long SHA-256 strings, and clean page flow.
    """
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer if output_path is None else output_path,
        pagesize=letter,
        leftMargin=36,
        rightMargin=36,
        topMargin=36,
        bottomMargin=36
    )

    styles = getSampleStyleSheet()

    # Custom typography styles
    title_style = ParagraphStyle(
        'DocTitle',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=18,
        leading=22,
        textColor=colors.HexColor('#0f172a')
    )
    subtitle_style = ParagraphStyle(
        'DocSub',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=8.5,
        leading=11,
        textColor=colors.HexColor('#64748b')
    )
    h1_style = ParagraphStyle(
        'Heading1_Custom',
        parent=styles['Heading1'],
        fontName='Helvetica-Bold',
        fontSize=10.5,
        leading=13,
        textColor=colors.HexColor('#0f172a'),
        spaceBefore=10,
        spaceAfter=4
    )
    body_style = ParagraphStyle(
        'Body_Custom',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=8,
        leading=11,
        textColor=colors.HexColor('#334155')
    )
    table_text = ParagraphStyle(
        'TableText',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=7.2,
        leading=9.5,
        textColor=colors.HexColor('#1e293b')
    )
    table_text_bold = ParagraphStyle(
        'TableTextBold',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=7.2,
        leading=9.5,
        textColor=colors.HexColor('#0f172a')
    )
    mono_wrap_style = ParagraphStyle(
        'MonoWrap',
        parent=styles['Normal'],
        fontName='Courier',
        fontSize=6.5,
        leading=8,
        textColor=colors.HexColor('#0f172a')
    )

    verdict_level, verdict_title = _resolve_verdict(analysis_data)
    malware_pct = analysis_data.get("malware_likelihood_percentage", analysis_data.get("risk_score_percentage", 0))
    confidence_pct = analysis_data.get("model_confidence_percentage", 100 - malware_pct if verdict_level != "HIGH_RISK" else malware_pct)

    if verdict_level == "HIGH_RISK":
        theme_color = colors.HexColor('#ef4444')
        bg_theme = colors.HexColor('#fef2f2')
        icon_str = "🔴"
    elif verdict_level == "NEEDS_CAUTION":
        theme_color = colors.HexColor('#d97706')
        bg_theme = colors.HexColor('#fffbeb')
        icon_str = "🟡"
    else:
        theme_color = colors.HexColor('#10b981')
        bg_theme = colors.HexColor('#f0fdf4')
        icon_str = "🟢"

    meta = analysis_data.get("apk_metadata", {})
    ai_exp = analysis_data.get("ai_explanation", {})
    perm_res = analysis_data.get("permission_analysis", {})
    perm_sum = perm_res.get("summary", {})
    perm_list = perm_res.get("permissions_detail", [])
    compound_risks = perm_res.get("compound_risks", []) or perm_res.get("suspicious_combinations", [])
    shap_factors = analysis_data.get("top_risk_factors", [])
    vt_data = analysis_data.get("virustotal", {})

    story = []

    # Header
    story.append(Paragraph("APKDefender 2.0 — APK Security Check Report", title_style))
    story.append(Paragraph(
        f"APK: {analysis_data.get('filename', 'Unknown')}  |  Date: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}  |  Report ID: {analysis_data.get('report_id', 'N/A')}",
        subtitle_style
    ))
    story.append(Spacer(1, 8))

    # 1. Quick Summary Banner (Table)
    verdict_data = [
        [
            Paragraph(
                f"<b>{icon_str} OVERALL RESULT: {verdict_title}</b><br/>"
                f"<font size=8 color='#475569'>Model Confidence: {confidence_pct}% | Feature Coverage: {analysis_data.get('feature_coverage_percentage', 100.0)}%</font>",
                ParagraphStyle('VTitle', parent=styles['Normal'], fontSize=12, leading=15, textColor=theme_color)
            ),
            Paragraph(
                f"<font size=16><b>{malware_pct}%</b></font><br/>"
                f"<font size=6.5 color='#64748b'>MALWARE LIKELIHOOD</font>",
                ParagraphStyle('VRisk', parent=styles['Normal'], fontSize=14, leading=16, alignment=2, textColor=theme_color)
            )
        ]
    ]
    verdict_table = Table(verdict_data, colWidths=[380, 160])
    verdict_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), bg_theme),
        ('BOX', (0, 0), (-1, -1), 1.5, theme_color),
        ('PADDING', (0, 0), (-1, -1), 6),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
    ]))
    story.append(verdict_table)
    story.append(Spacer(1, 6))

    # VirusTotal External Reputation Box
    vt_status = vt_data.get("status", "api_key_missing")
    vt_ratio = vt_data.get("detection_ratio", "N/A")
    vt_msg = vt_data.get("status_message", "VirusTotal check not performed.")
    vt_data_table = [
        [
            Paragraph(f"<b>VirusTotal External Reputation:</b> {vt_ratio} engines flagged | Status: {vt_status.title()}", table_text_bold),
            Paragraph(f"<font size=7 color='#64748b'>{vt_msg[:90]}</font>", table_text)
        ]
    ]
    vt_table = Table(vt_data_table, colWidths=[240, 300])
    vt_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#f8fafc')),
        ('BOX', (0, 0), (-1, -1), 0.75, colors.HexColor('#cbd5e1')),
        ('PADDING', (0, 0), (-1, -1), 5),
    ]))
    story.append(vt_table)
    story.append(Spacer(1, 6))

    # In Simple Words
    story.append(Paragraph("<b>In Simple Words:</b>", h1_style))
    story.append(Paragraph(ai_exp.get('why', 'No assessment summary available.'), body_style))
    story.append(Spacer(1, 6))

    # Recommendation Box
    story.append(Paragraph("<b>Actionable Recommendation:</b>", h1_style))
    rec_box = Table([[Paragraph(ai_exp.get('what_should_i_do', 'Verify source before installation.'), body_style)]], colWidths=[540])
    rec_box.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), bg_theme),
        ('BOX', (0, 0), (-1, -1), 1, theme_color),
        ('PADDING', (0, 0), (-1, -1), 6),
    ]))
    story.append(rec_box)
    story.append(Spacer(1, 6))

    # 2. APK Information & Model Result Table
    story.append(Paragraph("Application Details & Security Result", h1_style))
    sha256_full = str(meta.get("sha256", "N/A"))
    cov_pct = analysis_data.get("feature_coverage_percentage", 100.0)
    info_data = [
        [Paragraph("Filename", table_text_bold), Paragraph(str(analysis_data.get("filename", "N/A")), table_text), Paragraph("Binary Prediction", table_text_bold), Paragraph(f"<b>{analysis_data.get('prediction', 'UNKNOWN')}</b>", table_text)],
        [Paragraph("Package Name", table_text_bold), Paragraph(str(meta.get("package_name", "N/A")), table_text), Paragraph("Malware Likelihood", table_text_bold), Paragraph(f"{malware_pct}%", table_text)],
        [Paragraph("App Name", table_text_bold), Paragraph(str(meta.get("app_name", "N/A")), table_text), Paragraph("Model Confidence", table_text_bold), Paragraph(f"{confidence_pct}%", table_text)],
        [Paragraph("Version", table_text_bold), Paragraph(f"{meta.get('version_name', '1.0')} ({meta.get('version_code', 1)})", table_text), Paragraph("Feature Coverage", table_text_bold), Paragraph(f"{cov_pct}% ({analysis_data.get('compatibility_level', 'HIGH')})", table_text)],
        [Paragraph("APK Size", table_text_bold), Paragraph(str(meta.get("file_size_human", "N/A")), table_text), Paragraph("Decision Threshold", table_text_bold), Paragraph(str(analysis_data.get("threshold", 0.50)), table_text)],
        [Paragraph("SHA-256", table_text_bold), Paragraph(sha256_full, mono_wrap_style), Paragraph("VirusTotal Ratio", table_text_bold), Paragraph(str(vt_ratio), table_text)]
    ]
    info_table = Table(info_data, colWidths=[80, 190, 110, 160])
    info_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#f8fafc')),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#e2e8f0')),
        ('PADDING', (0, 0), (-1, -1), 3.5),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
    ]))
    story.append(info_table)
    story.append(Spacer(1, 6))

    # 3. What We Found in the App
    story.append(Paragraph("What We Found in the App", h1_style))
    for item in ai_exp.get("what_we_found", [])[:5]:
        story.append(Paragraph(f"• {item}", body_style))
    story.append(Spacer(1, 6))

    # 4. Smart Permissions Table
    high_cnt = perm_sum.get('high_risk_count', perm_sum.get('critical_count', 0) + perm_sum.get('high_count', 0))
    ctx_cnt = perm_sum.get('context_dependent_count', 0)
    story.append(Paragraph(f"Smart Permissions Analysis (Total: {perm_sum.get('total', 0)} | High Risk: {high_cnt} | Context-dependent: {ctx_cnt})", h1_style))
    
    perm_table_data = [[
        Paragraph("Permission", table_text_bold),
        Paragraph("Category", table_text_bold),
        Paragraph("Plain Explanation", table_text_bold)
    ]]
    for p in perm_list[:14]:
        perm_table_data.append([
            Paragraph(p.get("short_name", p.get("name")), table_text),
            Paragraph(p.get("smart_category", p.get("risk_level", "LOW")), table_text_bold),
            Paragraph(p.get("explanation", ""), table_text)
        ])
    perm_table = Table(perm_table_data, colWidths=[140, 80, 320])
    perm_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#e2e8f0')),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#cbd5e1')),
        ('PADDING', (0, 0), (-1, -1), 3),
    ]))
    story.append(perm_table)
    story.append(Spacer(1, 6))

    # 5. Technical ML Details
    story.append(Paragraph("Technical ML Details (For Cybersecurity Analysts)", h1_style))
    rf_data = [[Paragraph("Feature Name", table_text_bold), Paragraph("Value", table_text_bold), Paragraph("SHAP Contribution", table_text_bold)]]
    for rf in shap_factors[:5]:
        rf_data.append([
            Paragraph(rf.get("feature", "N/A"), table_text),
            Paragraph(f"{rf.get('value', 0.0):.1f}", table_text),
            Paragraph(f"+{rf.get('shap_impact', 0.0):.4f}", table_text_bold)
        ])
    rf_table = Table(rf_data, colWidths=[300, 80, 160])
    rf_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#f1f5f9')),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#e2e8f0')),
        ('PADDING', (0, 0), (-1, -1), 3),
    ]))
    story.append(rf_table)

    doc.build(story)

    if output_path is None:
        pdf_bytes = buffer.getvalue()
        buffer.close()
        return pdf_bytes
    return b""
