"""Модульні тести перевірки даних і правила варіанта 15 (score >= 8.0, AC == HIGH)."""

import copy

import pytest

from labs.lab04.analysis import build_report, extract_record

CVE_ID = "CVE-2099-10001"
VARIANT = 15


def cvss_of(payload):
    return payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0][
        "cvssData"
    ]


def decide(payload):
    return build_report(extract_record(payload, CVE_ID), CVE_ID, VARIANT)


@pytest.mark.parametrize(
    "score, complexity, expected",
    [
        (7.9, "HIGH", "other"),  # нижче порога
        (8.0, "HIGH", "review"),  # рівно на порозі
        (8.1, "HIGH", "review"),  # вище порога
        (10.0, "HIGH", "review"),
        (9.8, "LOW", "other"),  # висока оцінка, але невідповідна ознака
    ],
)
def test_threshold_and_field(sample, score, complexity, expected):
    data = cvss_of(sample)
    data["baseScore"] = score
    data["attackComplexity"] = complexity
    report = decide(sample)
    assert report["decision"] == expected
    assert report["observed"] == complexity
    assert report["score"] == score


def test_sample_gives_other_for_variant_15(sample):
    report = decide(sample)
    assert report == {
        "cve_id": CVE_ID,
        "variant": 15,
        "description": "Synthetic vulnerability for offline API testing.",
        "vuln_status": "Analyzed",
        "cvss_version": "3.1",
        "score": 9.8,
        "score_source": "nvd@nist.gov",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "rule": {"threshold": 8.0, "field": "attackComplexity", "expected": "HIGH"},
        "observed": "LOW",
        "decision": "other",
    }


def test_not_found():
    payload = {"startIndex": 0, "totalResults": 0, "vulnerabilities": []}
    report = decide(payload)
    assert report["decision"] == "not_found"
    assert report["rule"] == {
        "threshold": 8.0,
        "field": "attackComplexity",
        "expected": "HIGH",
    }
    for key in ("description", "vuln_status", "cvss_version", "score", "score_source"):
        assert report[key] is None
    assert report["vector"] is None and report["observed"] is None


def test_rejected_ignores_high_score(sample):
    sample["vulnerabilities"][0]["cve"]["vulnStatus"] = "Rejected"
    cvss_of(sample)["attackComplexity"] = "HIGH"
    report = decide(sample)
    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert report["description"] == "Synthetic vulnerability for offline API testing."
    assert report["score"] is None and report["observed"] is None


def test_missing_status_is_insufficient(sample):
    del sample["vulnerabilities"][0]["cve"]["vulnStatus"]
    report = decide(sample)
    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] is None
    assert report["score"] is None


@pytest.mark.parametrize("variant_of_missing", ["metrics", "cvssMetricV31", "empty"])
def test_missing_score_is_insufficient(sample, variant_of_missing):
    cve = sample["vulnerabilities"][0]["cve"]
    if variant_of_missing == "metrics":
        del cve["metrics"]
    elif variant_of_missing == "cvssMetricV31":
        del cve["metrics"]["cvssMetricV31"]
    else:
        cve["metrics"]["cvssMetricV31"] = []
    report = decide(sample)
    assert report["decision"] == "insufficient_data"
    assert report["score"] is None


def test_missing_variant_field_is_insufficient(sample):
    del cvss_of(sample)["attackComplexity"]
    report = decide(sample)
    assert report["decision"] == "insufficient_data"
    assert report["score"] == 9.8
    assert report["observed"] is None


@pytest.mark.parametrize("bad", [None, "high", "MEDIUM", 1, True])
def test_bad_variant_field_raises(sample, bad):
    cvss_of(sample)["attackComplexity"] = bad
    with pytest.raises(ValueError):
        decide(sample)


@pytest.mark.parametrize(
    "bad", ["9.8", True, None, -0.1, 10.5, float("nan"), float("inf")]
)
def test_bad_score_raises(sample, bad):
    cvss_of(sample)["baseScore"] = bad
    with pytest.raises(ValueError):
        decide(sample)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda p: p.update(vulnerabilities=None),
        lambda p: p["vulnerabilities"].append({}),
        lambda p: p["vulnerabilities"][0]["cve"].update(id="CVE-2099-99999"),
        lambda p: p["vulnerabilities"][0]["cve"].update(vulnStatus=""),
        lambda p: p["vulnerabilities"][0]["cve"].update(metrics=None),
        lambda p: p["vulnerabilities"][0]["cve"]["metrics"].update(cvssMetricV31=None),
        lambda p: p["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"].append(
            "x"
        ),
        lambda p: p["vulnerabilities"][0]["cve"].update(descriptions="text"),
        lambda p: cvss_of(p).update(version="3.0"),
        lambda p: cvss_of(p).update(vectorString=""),
    ],
)
def test_invalid_structure_raises(sample, mutate):
    mutate(sample)
    with pytest.raises(ValueError):
        decide(sample)


def test_payload_not_dict_raises():
    with pytest.raises(ValueError):
        extract_record([], CVE_ID)


def _metric(source, metric_type, score, complexity):
    return {
        "source": source,
        "type": metric_type,
        "cvssData": {
            "version": "3.1",
            "baseScore": score,
            "attackComplexity": complexity,
        },
    }


def test_primary_has_priority_over_earlier_secondary(sample):
    sample["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"] = [
        _metric("vendor@example.com", "Secondary", 5.0, "LOW"),
        _metric("nvd@nist.gov", "Primary", 8.5, "HIGH"),
    ]
    report = decide(sample)
    assert report["score_source"] == "nvd@nist.gov"
    assert report["score"] == 8.5
    assert report["decision"] == "review"


def test_first_metric_used_without_primary(sample):
    sample["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"] = [
        _metric("first@example.com", "Secondary", 6.0, "HIGH"),
        _metric("second@example.com", "Secondary", 9.0, "HIGH"),
    ]
    report = decide(sample)
    assert report["score_source"] == "first@example.com"
    assert report["decision"] == "other"


def test_optional_fields_missing_give_null(sample):
    metric = sample["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]
    del metric["source"]
    del metric["cvssData"]["version"]
    del metric["cvssData"]["vectorString"]
    del sample["vulnerabilities"][0]["cve"]["descriptions"]
    report = decide(sample)
    assert report["score_source"] is None
    assert report["cvss_version"] is None
    assert report["vector"] is None
    assert report["description"] is None
    assert report["decision"] == "other"


def test_payload_not_modified(sample):
    before = copy.deepcopy(sample)
    decide(sample)
    assert sample == before
