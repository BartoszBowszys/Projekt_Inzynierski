import json

import pytest

from security_gate.errors import ReportParseError
from security_gate.parser import (
    load_image_report,
    load_json_file,
    load_source_report,
    parse_image_report,
    parse_source_report,
)

from conftest import SECRET_MARKER


def test_image_fail_fixture_normalized(fixtures):
    scan = load_image_report(fixtures / "trivy_image_fail.json")
    assert scan.scan == "image" and scan.artifact_type == "container_image"
    assert scan.os_family == "debian" and scan.os_name == "12.8"
    assert len(scan.findings) == 5
    crit = scan.findings[0]
    assert (crit.id, crit.severity, crit.package, crit.fixed_version) == ("CVE-2099-0001", "CRITICAL", "libexample", "1.0-2")
    unfixed = scan.findings[1]
    assert unfixed.fixed_version == "" and not unfixed.has_fix and unfixed.status == "affected"
    assert scan.findings[3].severity == "UNKNOWN"
    assert scan.findings[4].id == "GHSA-xxxx-xxxx-0001"  # z drugiego Result (lang-pkgs)


def test_clean_and_missing_results_yield_no_findings(fixtures):
    assert load_image_report(fixtures / "trivy_image_clean.json").findings == []
    assert load_image_report(fixtures / "trivy_image_no_results.json").findings == []
    assert load_source_report(fixtures / "trivy_secrets_clean.json").findings == []


def test_missing_and_unknown_fields_are_handled_deliberately():
    data = {
        "SchemaVersion": 2, "ArtifactName": "x", "ArtifactType": "container_image",
        "Results": [{"Target": "t", "Vulnerabilities": [{"Severity": "weird"}, {"VulnerabilityID": "CVE-1", "Severity": "high"}]}],
    }
    a, b = parse_image_report(data).findings
    assert a.severity == "UNKNOWN" and a.id == "(brak-id)" and a.package == "(nieznany pakiet)"
    assert b.severity == "HIGH"


def test_secret_findings_keep_only_redacted_metadata(fixtures):
    scan = load_source_report(fixtures / "trivy_secrets_found.json")
    assert [f.target for f in scan.findings] == ["config/settings.env", "tests/data/sample.txt"]
    f = scan.findings[0]
    assert (f.id, f.severity, f.start_line, f.end_line) == ("generic-api-token", "HIGH", 3, 3)
    assert SECRET_MARKER not in repr(scan) and SECRET_MARKER not in json.dumps([x.to_dict() for x in scan.findings])
    assert f.to_dict()["value"] == "[REDACTED]"


def test_image_parser_ignores_secrets_and_source_parser_ignores_vulns():
    img = {"SchemaVersion": 2, "ArtifactName": "i", "ArtifactType": "container_image",
           "Results": [{"Target": "t", "Secrets": [{"RuleID": "r", "Severity": "HIGH"}]}]}
    assert parse_image_report(img).findings == []
    src = {"SchemaVersion": 2, "ArtifactName": "d", "ArtifactType": "filesystem",
           "Results": [{"Target": "t", "Vulnerabilities": [{"VulnerabilityID": "CVE-1", "Severity": "HIGH"}]}]}
    assert parse_source_report(src).findings == []


@pytest.mark.parametrize(
    "data",
    [
        [],
        "text",
        {"SchemaVersion": 1, "ArtifactName": "x", "ArtifactType": "container_image"},
        {"ArtifactName": "x", "ArtifactType": "container_image"},
        {"SchemaVersion": 2, "ArtifactName": "x", "ArtifactType": "filesystem"},  # zły typ dla obrazu
        {"SchemaVersion": 2, "ArtifactType": "container_image"},  # brak ArtifactName
        {"SchemaVersion": 2, "ArtifactName": "x", "ArtifactType": "container_image", "Results": {"a": 1}},
        {"SchemaVersion": 2, "ArtifactName": "x", "ArtifactType": "container_image", "Results": ["x"]},
        {"SchemaVersion": 2, "ArtifactName": "x", "ArtifactType": "container_image",
         "Results": [{"Target": "t", "Vulnerabilities": "oops"}]},
    ],
)
def test_malformed_structure_is_error_not_empty_result(data):
    with pytest.raises(ReportParseError):
        parse_image_report(data)


def test_source_report_rejects_image_artifact_type():
    with pytest.raises(ReportParseError):
        parse_source_report({"SchemaVersion": 2, "ArtifactName": "x", "ArtifactType": "container_image"})


def test_file_errors(fixtures, tmp_path):
    with pytest.raises(ReportParseError, match="JSON"):
        load_json_file(fixtures / "malformed.json")
    with pytest.raises(ReportParseError, match="schematu"):
        load_image_report(fixtures / "trivy_wrong_schema.json")
    with pytest.raises(ReportParseError):
        load_json_file(tmp_path / "missing.json")
    empty = tmp_path / "empty.json"
    empty.write_text("  \n")
    with pytest.raises(ReportParseError, match="pusty"):
        load_json_file(empty)


def test_json_error_message_does_not_echo_document(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text('{"Match": "' + "TOPSECRETVALUE" + '" oops')
    with pytest.raises(ReportParseError) as exc:
        load_json_file(bad)
    assert "TOPSECRETVALUE" not in str(exc.value)
