"""CLI entry point for burp-report tool."""

import secrets
from pathlib import Path
from typing import Optional

import typer

app = typer.Typer(
    name="burp-report",
    help="Burp Suite Report Generator and Dashboard",
    no_args_is_help=True,
)


@app.command("import")
def import_xml(
    files: list[Path] = typer.Argument(..., help="Burp XML export file(s)"),
    project: str = typer.Option(..., "--project", "-p", help="Project name (created if new)"),
    client: str = typer.Option("", "--client", "-c", help="Client organization name"),
) -> None:
    """Import findings from Burp Suite XML export file(s)."""
    from burp_report.db.models import Finding, Project, RequestResponse
    from burp_report.db.session import get_session_factory
    from burp_report.parser.burp_xml import parse_burp_xml

    Session = get_session_factory()

    for file_path in files:
        if not file_path.exists():
            typer.echo(f"Error: File not found: {file_path}", err=True)
            raise typer.Exit(1)
        if not file_path.suffix.lower() == ".xml":
            typer.echo(f"Error: Expected .xml file, got: {file_path}", err=True)
            raise typer.Exit(1)

    with Session() as session:
        # Get or create project
        proj = session.query(Project).filter_by(name=project).first()
        if proj is None:
            token = secrets.token_urlsafe(32)
            proj = Project(name=project, client_name=client, access_token=token)
            session.add(proj)
            session.flush()
            typer.echo(f"Created project: {project}")
            typer.echo(f"  Client access token: {token}")

        total_imported = 0
        total_skipped = 0

        for file_path in files:
            typer.echo(f"Parsing {file_path.name}...")
            findings = parse_burp_xml(str(file_path))

            imported = 0
            skipped = 0

            for pf in findings:
                # Skip duplicates by serial number
                if pf.serial_number:
                    existing = (
                        session.query(Finding)
                        .filter_by(project_id=proj.id, serial_number=pf.serial_number)
                        .first()
                    )
                    if existing:
                        skipped += 1
                        continue

                finding = Finding(
                    project_id=proj.id,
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
                session.add(finding)
                session.flush()

                for prr in pf.request_responses:
                    rr = RequestResponse(
                        finding_id=finding.id,
                        request_method=prr.request_method,
                        request=prr.request,
                        response=prr.response,
                        response_redirected=prr.response_redirected,
                    )
                    session.add(rr)

                imported += 1

            typer.echo(f"  Imported: {imported}, Skipped (duplicates): {skipped}")
            total_imported += imported
            total_skipped += skipped

        session.commit()
        typer.echo(f"\nTotal: {total_imported} findings imported, {total_skipped} skipped")
        typer.echo(f"Project '{project}' now has {len(proj.findings)} findings")


@app.command("projects")
def list_projects() -> None:
    """List all projects with finding summaries."""
    from burp_report.db.models import Project
    from burp_report.db.session import get_session_factory

    Session = get_session_factory()
    with Session() as session:
        projects = session.query(Project).all()
        if not projects:
            typer.echo("No projects found. Import a Burp XML file first.")
            return

        for proj in projects:
            counts = proj.severity_counts
            typer.echo(f"\n{proj.name}")
            typer.echo(f"  Client: {proj.client_name or '(not set)'}")
            typer.echo(f"  Findings: {proj.total_findings}")
            typer.echo(
                f"  Severity: H:{counts['High']} M:{counts['Medium']} "
                f"L:{counts['Low']} I:{counts['Information']}"
            )
            typer.echo(f"  Created: {proj.created_at:%Y-%m-%d %H:%M}")


@app.command("report")
def generate_report(
    project: str = typer.Argument(..., help="Project name"),
    output: Path = typer.Option(Path("report.pdf"), "--output", "-o", help="Output PDF path"),
    include_info: bool = typer.Option(False, "--include-info", help="Include Informational findings"),
    include_rr: bool = typer.Option(True, "--include-rr/--no-rr", help="Include request/response appendix"),
) -> None:
    """Generate a professional PDF pentest report."""
    from burp_report.db.models import Project
    from burp_report.db.session import get_session_factory
    from burp_report.report.generator import generate_pdf_report

    Session = get_session_factory()
    with Session() as session:
        proj = session.query(Project).filter_by(name=project).first()
        if proj is None:
            typer.echo(f"Error: Project not found: {project}", err=True)
            raise typer.Exit(1)

        if not proj.findings:
            typer.echo("Error: Project has no findings.", err=True)
            raise typer.Exit(1)

        typer.echo(f"Generating report for '{project}'...")
        generate_pdf_report(
            project=proj,
            output_path=output,
            include_info=include_info,
            include_rr=include_rr,
        )
        typer.echo(f"Report saved to: {output}")


@app.command("serve")
def serve(
    host: str = typer.Option("127.0.0.1", "--host", help="Bind host"),
    port: int = typer.Option(8000, "--port", help="Bind port"),
    reload: bool = typer.Option(False, "--reload", help="Enable auto-reload (dev mode)"),
) -> None:
    """Start the interactive web dashboard."""
    import uvicorn

    typer.echo(f"Starting dashboard at http://{host}:{port}")
    uvicorn.run(
        "burp_report.web.app:create_app",
        host=host,
        port=port,
        reload=reload,
        factory=True,
    )


if __name__ == "__main__":
    app()
