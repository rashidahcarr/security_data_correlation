import json

import run


def test_planted_attack_becomes_the_top_incident(data_dir):
    _, alerts, incidents, report = run.pipeline(data_dir)
    takeover = report["attacks"]["account_takeover"]
    assert takeover["stages_detected"] == takeover["stages_total"] == 5
    assert takeover["incident_rank"] == 1
    assert takeover["completeness"] == 1.0 and takeover["purity"] == 1.0
    assert len(incidents) < len(alerts)
    assert set(incidents[0]["sources"]) == {"auth", "network", "endpoint"}


def test_raw_logs_carry_no_labels(data_dir):
    text = (data_dir / "raw" / "auth_windows.jsonl").read_text()
    assert "attack" not in text and "stage" not in text


def test_run_writes_results(data_dir, tmp_path):
    out = tmp_path / "results"
    run.main(["--data-dir", str(data_dir), "--out", str(out)])
    for name in ("summary.md", "incidents.md", "incidents.json", "alerts.csv", "metrics.json", "normalized_events.csv"):
        assert (out / name).exists()
    assert json.loads((out / "metrics.json").read_text())["window_sensitivity"]
