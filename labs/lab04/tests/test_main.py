"""Тести CLI: локальний режим, мережевий режим із підміною клієнта, коди завершення."""

import json
from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import main as cli

CVE_ID = "CVE-2099-10001"


def write_json(tmp_path, payload):
    path = tmp_path / "response.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def test_local_run_builds_report(tmp_path, sample, capsys, monkeypatch):
    fetch = Mock()
    monkeypatch.setattr(cli.api_client, "fetch_response", fetch)
    path = write_json(tmp_path, sample)

    code = cli.main(["--cve", CVE_ID, "--input", str(path)])
    out, err = capsys.readouterr()
    assert code == 0
    assert err == ""
    report = json.loads(out)
    assert report["decision"] == "other"
    assert report["variant"] == 15
    assert report["observed"] == "LOW"
    fetch.assert_not_called()


def test_local_review_case(tmp_path, sample, capsys):
    data = sample["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0][
        "cvssData"
    ]
    data["attackComplexity"] = "HIGH"
    data["baseScore"] = 8.0
    code = cli.main(["--cve", CVE_ID, "--input", str(write_json(tmp_path, sample))])
    assert code == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "review"


def test_not_found_exit_code_zero(tmp_path, capsys):
    path = write_json(tmp_path, {"vulnerabilities": []})
    assert cli.main(["--cve", CVE_ID, "--input", str(path)]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "not_found"


def test_missing_file(tmp_path, capsys):
    code = cli.main(["--cve", CVE_ID, "--input", str(tmp_path / "missing.json")])
    out, err = capsys.readouterr()
    assert code == 1
    assert out == ""
    assert "не знайдено" in err
    assert "Traceback" not in err


def test_invalid_json_file(tmp_path, capsys):
    path = tmp_path / "bad.json"
    path.write_text("{not json", encoding="utf-8")
    code = cli.main(["--cve", CVE_ID, "--input", str(path)])
    out, err = capsys.readouterr()
    assert code == 1
    assert out == ""
    assert "JSON" in err


def test_invalid_structure(tmp_path, capsys):
    path = write_json(tmp_path, {"vulnerabilities": "oops"})
    assert cli.main(["--cve", CVE_ID, "--input", str(path)]) == 1
    assert "структура" in capsys.readouterr().err


@pytest.mark.parametrize(
    "bad_id", ["cve-2099-10001", "CVE-99-1", "CVE-2099-123", "X CVE-2099-10001"]
)
def test_bad_cve_argument(bad_id, capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--cve", bad_id])
    assert exc.value.code == 2


def test_missing_cve_argument():
    with pytest.raises(SystemExit) as exc:
        cli.main([])
    assert exc.value.code == 2


@pytest.mark.parametrize("bad_variant", [0, 16, True, "15", 15.0])
def test_bad_variant_number(monkeypatch, capsys, bad_variant):
    monkeypatch.setattr(cli, "VARIANT_NUMBER", bad_variant)
    assert cli.main(["--cve", CVE_ID]) == 2
    assert "VARIANT_NUMBER" in capsys.readouterr().err


def test_network_mode_uses_client(monkeypatch, sample, capsys):
    fetch = Mock(return_value=sample)
    monkeypatch.setattr(cli.api_client, "fetch_response", fetch)
    assert cli.main(["--cve", CVE_ID]) == 0
    fetch.assert_called_once_with(CVE_ID)
    assert json.loads(capsys.readouterr().out)["cve_id"] == CVE_ID


def _http_error(status):
    response = Mock(spec=requests.Response)
    response.status_code = status
    return requests.exceptions.HTTPError("err", response=response)


@pytest.mark.parametrize(
    "exc, fragment",
    [
        (requests.exceptions.ConnectTimeout(), "час очікування"),
        (requests.exceptions.ConnectionError(), "з'єднатися"),
        (_http_error(404), "404"),
        (requests.exceptions.JSONDecodeError("Invalid JSON", "{", 1), "JSON"),
    ],
)
def test_network_errors(monkeypatch, capsys, exc, fragment):
    monkeypatch.setenv("NVD_API_KEY", "secret-test-key")
    monkeypatch.setattr(cli.api_client, "fetch_response", Mock(side_effect=exc))
    code = cli.main(["--cve", CVE_ID])
    out, err = capsys.readouterr()
    assert code == 1
    assert out == ""
    assert fragment in err
    assert "secret-test-key" not in err
