"""Dashboard HTML routes."""

from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, Query, Request, UploadFile, File, Form
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from burp_report.config import TEMPLATES_DIR
from burp_report.db.models import Finding, Project
from burp_report.db.session import get_session_factory

router = APIRouter()
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))


def get_db():
    Session = get_session_factory()
    session = Session()
    try:
        yield session
    finally:
        session.close()


@router.get("/", response_class=HTMLResponse)
def projects_list(request: Request, db=Depends(get_db)):
    """Home page — list all projects."""
    projects = db.query(Project).order_by(Project.created_at.desc()).all()
    return templates.TemplateResponse(
        "projects.html",
        {"request": request, "projects": projects},
    )


@router.get("/project/{project_id}", response_class=HTMLResponse)
def project_overview(
    request: Request,
    project_id: int,
    token: Optional[str] = Query(None),
    db=Depends(get_db),
):
    """Project overview with charts and stats."""
    project = db.get(Project, project_id)
    if project is None:
        return HTMLResponse("Project not found", status_code=404)

    findings = project.findings
    severity_counts = project.severity_counts

    # Host breakdown
    host_counts: dict[str, int] = {}
    for f in findings:
        host_counts[f.host] = host_counts.get(f.host, 0) + 1

    return templates.TemplateResponse(
        "overview.html",
        {
            "request": request,
            "project": project,
            "severity_counts": severity_counts,
            "host_counts": dict(sorted(host_counts.items(), key=lambda x: -x[1])[:10]),
            "total_findings": len(findings),
            "token": token,
        },
    )


@router.get("/project/{project_id}/findings", response_class=HTMLResponse)
def findings_list(
    request: Request,
    project_id: int,
    severity: Optional[str] = Query(None),
    host: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    token: Optional[str] = Query(None),
    db=Depends(get_db),
):
    """Filterable findings list."""
    project = db.get(Project, project_id)
    if project is None:
        return HTMLResponse("Project not found", status_code=404)

    query = db.query(Finding).filter_by(project_id=project_id)

    if severity:
        query = query.filter_by(severity=severity)
    if host:
        query = query.filter_by(host=host)
    if search:
        query = query.filter(Finding.name.ilike(f"%{search}%"))

    findings = query.all()
    findings.sort(key=lambda f: f.severity_rank)

    # Unique hosts for filter dropdown
    all_hosts = sorted(set(f.host for f in project.findings))

    return templates.TemplateResponse(
        "findings.html",
        {
            "request": request,
            "project": project,
            "findings": findings,
            "all_hosts": all_hosts,
            "current_severity": severity,
            "current_host": host,
            "current_search": search or "",
            "token": token,
        },
    )


@router.get("/project/{project_id}/finding/{finding_id}", response_class=HTMLResponse)
def finding_detail(
    request: Request,
    project_id: int,
    finding_id: int,
    token: Optional[str] = Query(None),
    db=Depends(get_db),
):
    """Single finding detail with request/response."""
    finding = db.query(Finding).filter_by(id=finding_id, project_id=project_id).first()
    if finding is None:
        return HTMLResponse("Finding not found", status_code=404)

    return templates.TemplateResponse(
        "finding.html",
        {
            "request": request,
            "project": finding.project,
            "finding": finding,
            "token": token,
        },
    )


@router.get("/project/{project_id}/report/download")
def download_report(
    project_id: int,
    include_info: bool = Query(False),
    include_rr: bool = Query(True),
    db=Depends(get_db),
):
    """Generate and download PDF report."""
    from burp_report.report.generator import generate_pdf_report

    project = db.get(Project, project_id)
    if project is None:
        return HTMLResponse("Project not found", status_code=404)

    output_path = Path(f"/tmp/burp_report_{project_id}.pdf")
    generate_pdf_report(
        project=project,
        output_path=output_path,
        include_info=include_info,
        include_rr=include_rr,
    )

    safe_name = project.name.replace(" ", "_").replace("/", "_")
    return FileResponse(
        output_path,
        media_type="application/pdf",
        filename=f"{safe_name}_report.pdf",
    )


@router.post("/project/{project_id}/import")
async def import_xml_upload(
    project_id: int,
    file: UploadFile = File(...),
    db=Depends(get_db),
):
    """Import Burp XML via file upload."""
    from burp_report.db.models import RequestResponse
    from burp_report.parser.burp_xml import parse_burp_xml
    import tempfile

    project = db.get(Project, project_id)
    if project is None:
        return HTMLResponse("Project not found", status_code=404)

    # Save uploaded file temporarily
    with tempfile.NamedTemporaryFile(suffix=".xml", delete=False) as tmp:
        content = await file.read()
        tmp.write(content)
        tmp_path = tmp.name

    try:
        findings_data = parse_burp_xml(tmp_path)
    finally:
        Path(tmp_path).unlink(missing_ok=True)

    imported = 0
    for pf in findings_data:
        if pf.serial_number:
            existing = (
                db.query(Finding)
                .filter_by(project_id=project.id, serial_number=pf.serial_number)
                .first()
            )
            if existing:
                continue

        finding = Finding(
            project_id=project.id,
            serial_number=pf.serial_number,
            burp_type=pf.burp_type,
            name=pf.name,
            host=pf.host,
            host_ip=pf.host_ip,
            path=pf.path,
            location=pf.location,
            severity=pf.severity,
            confidence=pf.confidence,
            issue_background=pf.issue_background,
            remediation_background=pf.remediation_background,
            issue_detail=pf.issue_detail,
            remediation_detail=pf.remediation_detail,
            references=pf.references,
            vulnerability_classifications=pf.vulnerability_classifications,
            cwe=pf.cwe,
        )
        db.add(finding)
        db.flush()

        for prr in pf.request_responses:
            rr = RequestResponse(
                finding_id=finding.id,
                request_method=prr.request_method,
                request=prr.request,
                response=prr.response,
                response_redirected=prr.response_redirected,
            )
            db.add(rr)

        imported += 1

    db.commit()
    return RedirectResponse(
        url=f"/project/{project_id}?imported={imported}",
        status_code=303,
    )
