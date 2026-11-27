"""
Unit tests for VirusTotal Integration in APKDefender 2.0.
Verifies SHA-256 lookup, mock responses (200, 404, 429, errors),
in-memory caching, and graceful fallback when API key is missing.
"""

import pytest
from unittest.mock import MagicMock, patch
from fastapi.testclient import TestClient

from src.services.virustotal import VirusTotalService
import app as main_app


@pytest.fixture
def mock_vt_clean_response():
    return {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "harmless": 40,
                    "type-unsupported": 2,
                    "suspicious": 0,
                    "confirmed-timeout": 0,
                    "timeout": 0,
                    "failure": 0,
                    "malicious": 0,
                    "undetected": 30
                },
                "last_analysis_date": 1698765432,
                "reputation": 10,
                "last_analysis_results": {
                    "VendorA": {"category": "undetected", "result": None},
                    "VendorB": {"category": "harmless", "result": "clean"}
                }
            }
        }
    }


@pytest.fixture
def mock_vt_malicious_response():
    return {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "harmless": 10,
                    "type-unsupported": 0,
                    "suspicious": 2,
                    "confirmed-timeout": 0,
                    "timeout": 0,
                    "failure": 0,
                    "malicious": 14,
                    "undetected": 46
                },
                "last_analysis_date": 1698765432,
                "reputation": -45,
                "last_analysis_results": {
                    "Engine1": {"category": "malicious", "result": "Trojan.Android.Agent"},
                    "Engine2": {"category": "malicious", "result": "Android.Riskware"}
                }
            }
        }
    }


def test_virustotal_no_api_key():
    """Verify graceful fallback when no API key is configured."""
    service = VirusTotalService(api_key="")
    result = service.lookup_sha256("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    
    assert result["configured"] is False
    assert result["status"] == "api_key_missing"
    assert result["detection_ratio"] == "N/A"
    assert result["positives"] == 0
    assert "not configured" in result["status_label"].lower()


def test_virustotal_clean_lookup(mock_vt_clean_response):
    """Verify parsing of clean 0-detection response."""
    service = VirusTotalService(api_key="mock_test_key")
    test_hash = "a" * 64

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = mock_vt_clean_response

    with patch("httpx.Client.get", return_value=mock_resp):
        result = service.lookup_sha256(test_hash)

    assert result["configured"] is True
    assert result["status"] == "found"
    assert result["positives"] == 0
    assert result["total"] == 70
    assert result["detection_ratio"] == "0/70"
    assert result["permalink"] == f"https://www.virustotal.com/gui/file/{test_hash}"
    assert "Clean across" in result["summary"]


def test_virustotal_malicious_lookup(mock_vt_malicious_response):
    """Verify parsing of malicious detection response."""
    service = VirusTotalService(api_key="mock_test_key")
    test_hash = "b" * 64

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = mock_vt_malicious_response

    with patch("httpx.Client.get", return_value=mock_resp):
        result = service.lookup_sha256(test_hash)

    assert result["status"] == "found"
    assert result["positives"] == 14
    assert result["total"] == 72
    assert result["detection_ratio"] == "14/72"
    assert len(result["detections"]) == 2
    assert "14 of 72 security vendors" in result["summary"]


def test_virustotal_404_not_found():
    """Verify that 404 is reported as 'not found' and NOT 'safe'."""
    service = VirusTotalService(api_key="mock_test_key")
    test_hash = "c" * 64

    mock_resp = MagicMock()
    mock_resp.status_code = 404

    with patch("httpx.Client.get", return_value=mock_resp):
        result = service.lookup_sha256(test_hash)

    assert result["status"] == "not_found"
    assert result["detection_ratio"] == "N/A"
    assert "not found in virustotal" in result["summary"].lower()
    assert "not mean it is safe" in result["summary"].lower()


def test_virustotal_429_rate_limited():
    """Verify that 429 returns rate limited status without raising exception."""
    service = VirusTotalService(api_key="mock_test_key")
    test_hash = "d" * 64

    mock_resp = MagicMock()
    mock_resp.status_code = 429

    with patch("httpx.Client.get", return_value=mock_resp):
        result = service.lookup_sha256(test_hash)

    assert result["status"] == "rate_limited"
    assert result["detection_ratio"] == "N/A"
    assert "rate limit" in result["summary"].lower()


def test_virustotal_cache_prevents_duplicate_http():
    """Verify in-memory caching prevents redundant HTTP calls."""
    service = VirusTotalService(api_key="mock_test_key")
    test_hash = "e" * 64

    mock_resp = MagicMock()
    mock_resp.status_code = 404

    with patch("httpx.Client.get", return_value=mock_resp) as mock_get:
        res1 = service.lookup_sha256(test_hash)
        res2 = service.lookup_sha256(test_hash)

        assert mock_get.call_count == 1
        assert res1 == res2


def test_virustotal_api_endpoint():
    """Verify standalone FastAPI GET /api/virustotal/{sha256} endpoint."""
    client = TestClient(main_app.app)
    
    # Invalid length hash
    bad_resp = client.get("/api/virustotal/1234")
    assert bad_resp.status_code == 400

    # Valid 64-char hash
    valid_hash = "0" * 64
    good_resp = client.get(f"/api/virustotal/{valid_hash}")
    assert good_resp.status_code == 200
    data = good_resp.json()
    assert "status" in data
    assert "detection_ratio" in data
