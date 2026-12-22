import json
from pathlib import Path

import pytest

from scripts import verify_public_samples as check


def rows(pack):
    path = next((check.REPO_ROOT / "previews" / pack).glob("*.jsonl"))
    return list(map(json.loads, path.read_text().splitlines()))


@pytest.mark.parametrize("pack", check.LABELS)
@pytest.mark.parametrize("change", ["unknown", "conflict", "duplicate", "hint", "missing"])
def test_invalid_previews(pack, change):
    data = rows(pack)
    check._check_preview(pack, data)
    if change == "unknown":
        data[0]["target"]["label"] = data[0]["rubric_trace"]["assigned_label"] = "invalid"
    elif change == "conflict":
        data[0]["rubric_trace"]["assigned_label"] = "invalid"
    elif change == "duplicate":
        data[0] = data[1]
    elif change == "hint":
        data[0]["id"] = data[0]["target"]["label"]
    else:
        data.pop()
    with pytest.raises(AssertionError):
        check._check_preview(pack, data)


@pytest.mark.parametrize("change", ["split", "evidence", "source"])
def test_invalid_trajectory(change):
    pack = "cyber-defense-public-v1"
    data = rows(pack)
    check._check_preview(pack, data)
    if change == "split":
        data[0]["split"] = "unlisted"
    elif change == "source":
        data[0]["source_id"] = "unknown"
    else:
        data[0]["final_report"]["evidence_event_ids"].append("never-observed")
    with pytest.raises(AssertionError):
        check._check_preview(pack, data)


def test_scan_skips_only_local_environment(tmp_path, monkeypatch):
    monkeypatch.setattr(check, "REPO_ROOT", tmp_path)
    local = tmp_path / ".venv"
    local.mkdir()
    sample = "somebody" + chr(64) + "example.test"
    (local / "activate").write_text(sample)
    assert check._scan_text_files()["files_scanned"] == 0
    (tmp_path / "new.txt").write_text(sample)
    with pytest.raises(AssertionError, match="email_address"):
        check._scan_text_files()
