"""Burp Suite XML export parser.

Parses Burp Suite Professional XML issue exports into structured data
suitable for database storage. Handles base64-encoded request/response
bodies and extracts CWE identifiers from vulnerability classifications.

Reference: DefectDojo's Burp parser pattern for edge-case handling.
"""

import base64
import re
from dataclasses import dataclass, field

from lxml import etree


@dataclass
class ParsedRequestResponse:
    request_method: str = ""
    request: str = ""
    response: str = ""
    response_redirected: bool = False


@dataclass
class ParsedFinding:
    serial_number: str = ""
    burp_type: str = ""
    name: str = ""
    host: str = ""
    host_ip: str = ""
    path: str = ""
    location: str = ""
    severity: str = "Information"
    confidence: str = ""
    issue_background: str = ""
    remediation_background: str = ""
    issue_detail: str = ""
    remediation_detail: str = ""
    references: str = ""
    vulnerability_classifications: str = ""
    cwe: str = ""
    request_responses: list[ParsedRequestResponse] = field(default_factory=list)


CWE_PATTERN = re.compile(r"CWE-(\d+)")
VALID_SEVERITIES = {"High", "Medium", "Low", "Information"}
MAX_RESPONSE_SIZE = 50 * 1024  # 50KB


def _get_text(element: etree._Element, tag: str) -> str:
    """Get text content of a child element, or empty string if missing."""
    child = element.find(tag)
    if child is not None and child.text:
        return child.text.strip()
    return ""


def _get_attr(element: etree._Element, tag: str, attr: str) -> str:
    """Get an attribute from a child element."""
    child = element.find(tag)
    if child is not None:
        return child.get(attr, "")
    return ""


def _decode_base64(data: str) -> str:
    """Decode base64 content, falling back to raw string on failure."""
    if not data:
        return ""
    try:
        decoded = base64.b64decode(data)
        # Try UTF-8 first, then latin-1 as fallback (handles binary)
        try:
            return decoded.decode("utf-8", errors="replace")
        except Exception:
            return decoded.decode("latin-1", errors="replace")
    except Exception:
        return data


def _extract_cwe(classifications: str) -> str:
    """Extract CWE ID from vulnerability classifications text."""
    if not classifications:
        return ""
    match = CWE_PATTERN.search(classifications)
    return match.group(1) if match else ""


def _normalize_severity(severity: str) -> str:
    """Normalize severity to expected values."""
    if severity in VALID_SEVERITIES:
        return severity
    # Some Burp versions use "Info" instead of "Information"
    if severity.lower() in ("info", "informational"):
        return "Information"
    return "Information"


def _parse_request_response(rr_element: etree._Element) -> ParsedRequestResponse:
    """Parse a single <requestresponse> element."""
    result = ParsedRequestResponse()

    req_el = rr_element.find("request")
    if req_el is not None:
        result.request_method = req_el.get("method", "")
        is_base64 = req_el.get("base64", "false").lower() == "true"
        raw = req_el.text or ""
        result.request = _decode_base64(raw) if is_base64 else raw

    resp_el = rr_element.find("response")
    if resp_el is not None:
        is_base64 = resp_el.get("base64", "false").lower() == "true"
        raw = resp_el.text or ""
        decoded = _decode_base64(raw) if is_base64 else raw
        # Truncate large responses
        if len(decoded) > MAX_RESPONSE_SIZE:
            decoded = decoded[:MAX_RESPONSE_SIZE] + "\n\n[... truncated ...]"
        result.response = decoded

    redirected = _get_text(rr_element, "responseRedirected")
    result.response_redirected = redirected.lower() == "true"

    return result


def parse_burp_xml(xml_path: str) -> list[ParsedFinding]:
    """Parse a Burp Suite XML issue export file.

    Args:
        xml_path: Path to the Burp XML export file.

    Returns:
        List of ParsedFinding objects.

    Raises:
        etree.XMLSyntaxError: If the XML is malformed.
        FileNotFoundError: If the file doesn't exist.
    """
    parser = etree.XMLParser(huge_tree=True, recover=True)
    tree = etree.parse(xml_path, parser)
    root = tree.getroot()

    if root.tag != "issues":
        raise ValueError(f"Expected root element <issues>, got <{root.tag}>")

    findings: list[ParsedFinding] = []

    for issue_el in root.findall("issue"):
        classifications = _get_text(issue_el, "vulnerabilityClassifications")

        finding = ParsedFinding(
            serial_number=_get_text(issue_el, "serialNumber"),
            burp_type=_get_text(issue_el, "type"),
            name=_get_text(issue_el, "name"),
            host=_get_text(issue_el, "host"),
            host_ip=_get_attr(issue_el, "host", "ip"),
            path=_get_text(issue_el, "path"),
            location=_get_text(issue_el, "location"),
            severity=_normalize_severity(_get_text(issue_el, "severity")),
            confidence=_get_text(issue_el, "confidence"),
            issue_background=_get_text(issue_el, "issueBackground"),
            remediation_background=_get_text(issue_el, "remediationBackground"),
            issue_detail=_get_text(issue_el, "issueDetail"),
            remediation_detail=_get_text(issue_el, "remediationDetail"),
            references=_get_text(issue_el, "references"),
            vulnerability_classifications=classifications,
            cwe=_extract_cwe(classifications),
        )

        for rr_el in issue_el.findall("requestresponse"):
            finding.request_responses.append(_parse_request_response(rr_el))

        findings.append(finding)

    return findings
