"""Tests for framework mappings."""

from ad_auditor.frameworks import get_cis_reference, get_mitre_mapping


def test_cis_reference():
    ref = get_cis_reference("kerberoastable_accounts")
    assert "CIS" in ref


def test_cis_missing():
    ref = get_cis_reference("nonexistent_check")
    assert ref == ""


def test_mitre_mapping():
    mapping = get_mitre_mapping("kerberoastable_accounts")
    assert mapping["id"] == "T1558.003"
    assert "Kerberoasting" in mapping["technique"]


def test_mitre_missing():
    mapping = get_mitre_mapping("nonexistent_check")
    assert mapping == {}


def test_all_mitre_have_id():
    from ad_auditor.frameworks import MITRE_MAPPINGS
    for key, val in MITRE_MAPPINGS.items():
        assert "id" in val, f"Missing id for {key}"
        assert "technique" in val, f"Missing technique for {key}"
        assert val["id"].startswith("T"), f"Invalid MITRE ID for {key}"
