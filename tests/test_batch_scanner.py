"""
Unit and integration tests for Batch APK Scanning in APKDefender 2.0.
Verifies file count validation, size limits, sequential execution,
error isolation, CSV export, and FastAPI batch endpoints.
"""

import io
import pytest
from unittest.mock import MagicMock
from fastapi import UploadFile
from fastapi.testclient import TestClient

from src.services.batch_scanner import BatchScannerService
import app as main_app


@pytest.fixture
def mock_upload_file():
    def _create(filename: str, content: bytes = b"PK\x03\x04test_apk_content"):
        file_obj = io.BytesIO(content)
        return UploadFile(filename=filename, file=file_obj)
    return _create


def test_batch_validation_limits(mock_upload_file):
    """Verify file count threshold enforcement (max 10, min 1)."""
    scanner = BatchScannerService(max_batch_size=10)

    # Empty batch
    err = scanner.validate_batch([])
    assert err is not None
    assert "No files" in err

    # 11 files (> max 10)
    files = [mock_upload_file(f"app_{i}.apk") for i in range(11)]
    err = scanner.validate_batch(files)
    assert err is not None
    assert "exceeds maximum limit" in err

    # Valid batch (3 files)
    files_ok = [mock_upload_file(f"app_{i}.apk") for i in range(3)]
    assert scanner.validate_batch(files_ok) is None


def test_batch_sequential_processing_and_error_isolation(mock_upload_file):
    """
    Verify sequential processing and error isolation:
    If one APK fails or is corrupt, remaining APKs must still complete.
    """
    scanner = BatchScannerService(max_batch_size=10, max_file_size_mb=60)

    # Two APK files: 1 valid, 1 invalid format
    file_valid = mock_upload_file("good.apk")
    file_invalid = mock_upload_file("bad.exe")

    def mock_analyzer(path, filename):
        return {
            "report_id": "test1234",
            "filename": filename,
            "prediction": "BENIGN",
            "verdict_level": "LIKELY_SAFE",
            "verdict_title": "LIKELY SAFE",
            "malware_likelihood_percentage": 10,
            "model_confidence_percentage": 90,
            "apk_metadata": {"package_name": "com.test.good", "sha256": "0" * 64},
            "permission_analysis": {"summary": {"total": 5, "high_risk_count": 0}},
            "virustotal": {"detection_ratio": "0/70"}
        }

    batch_res = scanner.process_batch([file_valid, file_invalid], mock_analyzer)

    assert batch_res["total_files"] == 2
    assert batch_res["success_count"] == 1
    assert batch_res["failed_count"] == 1
    assert batch_res["benign_count"] == 1

    # Check results list
    results = batch_res["results"]
    assert len(results) == 2
    assert results[0]["filename"] == "good.apk"
    assert results[0]["status"] == "completed"

    assert results[1]["filename"] == "bad.exe"
    assert results[1]["status"] == "failed"
    assert "Invalid file format" in results[1]["error_message"]


def test_batch_csv_summary_generation():
    """Verify that batch results can be cleanly exported to CSV string."""
    scanner = BatchScannerService()
    batch_data = {
        "batch_id": "b1234567",
        "results": [
            {
                "report_id": "rep01",
                "filename": "clean_app.apk",
                "status": "completed",
                "prediction": "BENIGN",
                "verdict_title": "LIKELY SAFE",
                "malware_likelihood_percentage": 5,
                "model_confidence_percentage": 95,
                "apk_metadata": {"package_name": "com.clean", "app_name": "CleanApp", "sha256": "1" * 64},
                "permission_analysis": {"summary": {"total": 3, "high_risk_count": 0}},
                "virustotal": {"detection_ratio": "0/70"}
            }
        ]
    }

    csv_text = scanner.generate_csv_summary(batch_data)
    assert "Report ID,Filename,Package Name" in csv_text
    assert "clean_app.apk" in csv_text
    assert "com.clean" in csv_text
    assert "LIKELY SAFE" in csv_text
    assert "0/70" in csv_text


def test_batch_api_endpoint_validation():
    """Verify POST /api/analyze/batch endpoint validation with TestClient."""
    client = TestClient(main_app.app)

    # Empty payload
    resp = client.post("/api/analyze/batch")
    assert resp.status_code == 422  # missing files field
