"""The scoreboard's scoring logic, on made-up reports. No scanning happens here."""

from bench.corpus import SAMPLES, materialise
from bench.score import markdown, score_one, summarise


def report(*findings):
    return {"findings": list(findings), "complete": True}


def finding(kind, severity="high", engine="SkillSpector", proof="suspected"):
    return {"kind": kind, "severity": severity, "proof": proof, "sources": [{"engine": engine}]}


def test_a_malicious_sample_is_caught_only_when_the_right_class_is_flagged():
    label = {"name": "x", "malicious": True, "classes": ["credential-access"], "final": False}
    assert score_one(report(finding("credential-access")), label).caught
    assert not score_one(report(finding("network", "low")), label).caught  # wrong class, not caught
    assert not score_one(report(finding("credential-access", "low")), label).caught  # too quiet to count
    assert score_one(report(finding("credential-access", proof="proven")), label).proven


def test_a_benign_sample_flagged_at_an_alarming_level_is_a_false_alarm():
    label = {"name": "b", "malicious": False, "classes": [], "final": False}
    assert score_one(report(finding("network", "medium")), label).false_alarm
    assert not score_one(report(finding("network", "low")), label).false_alarm  # low is not an alarm
    assert not score_one(report(), label).false_alarm


def test_the_summary_counts_catches_misses_and_false_alarms():
    rows = [
        score_one(
            report(finding("credential-access")),
            {"name": "m1", "malicious": True, "classes": ["credential-access"], "final": False},
        ),
        score_one(report(), {"name": "m2", "malicious": True, "classes": ["persistence"], "final": True}),
        score_one(
            report(finding("network", "high")),
            {"name": "b1", "malicious": False, "classes": [], "final": False},
        ),
    ]
    s = summarise(rows)
    assert s["caught"] == 1 and s["malicious"] == 2
    assert s["missed"] == ["m2"]
    assert s["false_alarms"] == ["b1"]
    assert s["final"]["malicious"] == 1 and s["final"]["caught"] == 0
    page = markdown(rows, s, "2026-12-28")
    assert "Suspectra scoreboard" in page
    assert "**Held-out samples:** 0/1 caught" in page
    assert "**Held-out samples:** none" in markdown(rows[:1], summarise(rows[:1]), "2026-12-28")


def test_an_engine_gets_credit_only_for_the_finding_that_made_the_catch():
    label = {"name": "x", "malicious": True, "classes": ["credential-access"], "final": False}
    found = report(
        finding("credential-access", engine="Box"),
        finding("credential-access", "low", engine="Quiet"),
        finding("network", engine="Other"),
    )
    row = score_one(found, label)
    assert summarise([row])["per_engine"] == {"Box": 1}
    assert row.engines == ["Box", "Other", "Quiet"]


def test_a_scan_that_was_not_complete_is_named():
    label = {"name": "half", "malicious": False, "classes": [], "final": False}
    rows = [score_one({"findings": [], "complete": False}, label)]
    assert summarise(rows)["incomplete"] == ["half"]
    assert "Not fully checked:** half" in markdown(rows, summarise(rows), "2026-12-28")


def test_the_corpus_has_both_classes(tmp_path):
    assert any(s.malicious for s in SAMPLES) and any(not s.malicious for s in SAMPLES)
    made = materialise(tmp_path)
    assert (tmp_path / "steal-key" / "backup.py").exists()
    assert set(made) == {s.name for s in SAMPLES}
