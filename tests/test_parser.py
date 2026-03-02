"""Tests for the Burp XML parser."""

from burp_report.parser.burp_xml import (
    ParsedFinding,
    _decode_base64,
    _extract_cwe,
    _normalize_severity,
    parse_burp_xml,
)


def test_parse_sample_xml(sample_xml_path):
    """Parse the sample XML fixture and verify basic structure."""
    findings = parse_burp_xml(sample_xml_path)
    assert len(findings) == 6


def test_finding_fields(sample_xml_path):
    """Verify that parsed findings have correct field values."""
    findings = parse_burp_xml(sample_xml_path)
    sqli = findings[0]

    assert sqli.name == "SQL injection"
    assert sqli.severity == "High"
    assert sqli.confidence == "Certain"
    assert sqli.host == "https://app.example.com"
    assert sqli.host_ip == "192.168.1.10"
    assert sqli.path == "/api/login"
    assert sqli.serial_number == "1001"
    assert sqli.burp_type == "2097920"
    assert "username parameter" in sqli.location


def test_cwe_extraction(sample_xml_path):
    """Verify CWE IDs are extracted from vulnerability classifications."""
    findings = parse_burp_xml(sample_xml_path)
    sqli = findings[0]
    xss = findings[1]
    csrf = findings[2]

    assert sqli.cwe == "89"
    assert xss.cwe == "79"
    assert csrf.cwe == "352"


def test_severity_distribution(sample_xml_path):
    """Verify the distribution of severities in sample data."""
    findings = parse_burp_xml(sample_xml_path)
    severities = [f.severity for f in findings]

    assert severities.count("High") == 3
    assert severities.count("Medium") == 1
    assert severities.count("Low") == 1
    assert severities.count("Information") == 1


def test_base64_request_decoding(sample_xml_path):
    """Verify base64-encoded requests are decoded correctly."""
    findings = parse_burp_xml(sample_xml_path)
    sqli = findings[0]

    assert len(sqli.request_responses) == 1
    rr = sqli.request_responses[0]
    assert rr.request_method == "POST"
    assert "POST /api/login" in rr.request
    assert "username=' OR 1=1--" in rr.request


def test_base64_response_decoding(sample_xml_path):
    """Verify base64-encoded responses are decoded correctly."""
    findings = parse_burp_xml(sample_xml_path)
    sqli = findings[0]

    rr = sqli.request_responses[0]
    assert "200 OK" in rr.response
    assert "success" in rr.response


def test_plaintext_request_response(sample_xml_path):
    """Verify non-base64 requests/responses are handled."""
    findings = parse_burp_xml(sample_xml_path)
    xss = findings[1]

    assert len(xss.request_responses) == 1
    rr = xss.request_responses[0]
    assert rr.request_method == "GET"
    assert "/search?q=" in rr.request


def test_finding_without_request_response(sample_xml_path):
    """Findings without request/response should have empty list."""
    findings = parse_burp_xml(sample_xml_path)
    csrf = findings[2]

    assert len(csrf.request_responses) == 0


def test_multiple_hosts(sample_xml_path):
    """Verify findings from different hosts are parsed."""
    findings = parse_burp_xml(sample_xml_path)
    hosts = set(f.host for f in findings)
    assert "https://app.example.com" in hosts
    assert "https://api.example.com" in hosts


def test_decode_base64_helper():
    """Test the base64 decode helper function."""
    import base64

    original = "Hello, World!"
    encoded = base64.b64encode(original.encode()).decode()
    assert _decode_base64(encoded) == original


def test_decode_base64_empty():
    assert _decode_base64("") == ""


def test_decode_base64_invalid():
    """Invalid base64 should fall back to raw string."""
    result = _decode_base64("not-valid-base64!!!")
    assert isinstance(result, str)


def test_extract_cwe():
    assert _extract_cwe("CWE-89: SQL Injection") == "89"
    assert _extract_cwe("CWE-79: XSS") == "79"
    assert _extract_cwe("no cwe here") == ""
    assert _extract_cwe("") == ""


def test_normalize_severity():
    assert _normalize_severity("High") == "High"
    assert _normalize_severity("Medium") == "Medium"
    assert _normalize_severity("Low") == "Low"
    assert _normalize_severity("Information") == "Information"
    assert _normalize_severity("Info") == "Information"
    assert _normalize_severity("unknown") == "Information"
