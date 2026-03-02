"""PDF report generation using Jinja2 + WeasyPrint."""

import io
import base64
from collections import Counter
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from jinja2 import Environment, FileSystemLoader
from weasyprint import HTML

from burp_report.config import REPORT_TEMPLATES_DIR
from burp_report.db.models import Finding, Project

SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2, "Information": 3}
SEVERITY_COLORS = {
    "High": "#dc3545",
    "Medium": "#fd7e14",
    "Low": "#0dcaf0",
    "Information": "#6c757d",
}


def _severity_chart_base64(severity_counts: dict[str, int]) -> str:
    """Generate a severity distribution bar chart as base64 PNG."""
    labels = ["High", "Medium", "Low", "Information"]
    values = [severity_counts.get(s, 0) for s in labels]
    colors = [SEVERITY_COLORS[s] for s in labels]

    fig, ax = plt.subplots(figsize=(5, 3))
    bars = ax.bar(labels, values, color=colors, edgecolor="white", linewidth=0.5)
    ax.set_ylabel("Count")
    ax.set_title("Findings by Severity")
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)

    for bar, val in zip(bars, values):
        if val > 0:
            ax.text(
                bar.get_x() + bar.get_width() / 2,
                bar.get_height() + 0.3,
                str(val),
                ha="center",
                va="bottom",
                fontsize=10,
                fontweight="bold",
            )

    fig.tight_layout()
    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=150, bbox_inches="tight")
    plt.close(fig)
    buf.seek(0)
    return base64.b64encode(buf.read()).decode("ascii")


def _compute_stats(findings: list[Finding]) -> dict:
    """Compute summary statistics for the report."""
    severity_counts = Counter(f.severity for f in findings)
    host_counts = Counter(f.host for f in findings)
    return {
        "total": len(findings),
        "severity_counts": dict(severity_counts),
        "host_counts": dict(host_counts.most_common(10)),
        "unique_hosts": len(host_counts),
        "high_count": severity_counts.get("High", 0),
        "medium_count": severity_counts.get("Medium", 0),
        "low_count": severity_counts.get("Low", 0),
        "info_count": severity_counts.get("Information", 0),
    }


def generate_pdf_report(
    project: Project,
    output_path: Path,
    include_info: bool = False,
    include_rr: bool = True,
) -> Path:
    """Generate a PDF pentest report for the given project.

    Args:
        project: The project with loaded findings.
        output_path: Where to write the PDF.
        include_info: Whether to include Informational-severity findings.
        include_rr: Whether to include the request/response appendix.

    Returns:
        The output path.
    """
    # Filter and sort findings
    findings = [
        f
        for f in project.findings
        if include_info or f.severity != "Information"
    ]
    findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 99))

    stats = _compute_stats(findings)
    chart_b64 = _severity_chart_base64(stats["severity_counts"])

    # Render HTML from Jinja2 template
    env = Environment(loader=FileSystemLoader(str(REPORT_TEMPLATES_DIR)))
    template = env.get_template("report.html")

    html_content = template.render(
        project=project,
        findings=findings,
        stats=stats,
        chart_image=chart_b64,
        include_rr=include_rr,
        severity_colors=SEVERITY_COLORS,
    )

    # Convert HTML to PDF
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    HTML(string=html_content, base_url=str(REPORT_TEMPLATES_DIR)).write_pdf(str(output_path))

    return output_path
