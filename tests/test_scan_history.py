"""
Unit and integration tests for Scan History & Database Layer in APKDefender 2.0.
Verifies SQLite persistence, pagination, search, deletion, stats,
and report rehydration when evicted from in-memory cache.
"""

import pytest
import uuid
import json
from fastapi.testclient import TestClient

from src.database.session import init_db, SessionLocal
from src.database.models import ScanRecord
from src.database.history_service import (
    save_scan_record,
    get_scan_history,
    get_scan_by_id,
    get_scan_by_hash,
    search_scan_history,
    delete_scan_record,
    get_history_statistics
)
import app as main_app


@pytest.fixture(autouse=True)
def setup_db():
    init_db()


def test_save_and_retrieve_scan_record():
    """Verify persisting a scan record and retrieving its full dictionary."""
    scan_id = "test_" + str(uuid.uuid4())[:8]
    test_hash = "f" * 64

    data = {
        "report_id": scan_id,
        "filename": "demo_test.apk",
        "prediction": "BENIGN",
        "verdict_level": "LIKELY_SAFE",
        "verdict_title": "LIKELY SAFE",
        "risk_score": 0.12,
        "risk_score_percentage": 12,
        "model_confidence_percentage": 88,
        "apk_metadata": {
            "package_name": "com.example.demotest",
            "app_name": "DemoTest",
            "sha256": test_hash,
            "file_size_bytes": 102400,
            "file_size_human": "100.0 KB",
            "num_permissions": 4
        },
        "permission_analysis": {
            "summary": {"total": 4, "high_risk_count": 0, "critical_count": 0, "high_count": 0}
        },
        "virustotal": {
            "available": True,
            "status": "found",
            "detection_ratio": "0/72"
        }
    }

    record = save_scan_record(data, scan_type="single")
    assert record.scan_id == scan_id

    # Retrieve by ID
    retrieved = get_scan_by_id(scan_id)
    assert retrieved is not None
    assert retrieved["filename"] == "demo_test.apk"
    assert retrieved["prediction"] == "BENIGN"

    # Retrieve by Hash
    by_hash = get_scan_by_hash(test_hash)
    assert by_hash is not None
    assert by_hash["report_id"] == scan_id

    # Cleanup
    delete_scan_record(scan_id)


def test_search_and_pagination():
    """Verify searching by query and pagination."""
    unique_marker = str(uuid.uuid4())[:6]
    scan_id = f"pg_{unique_marker}"

    data = {
        "report_id": scan_id,
        "filename": f"app_{unique_marker}.apk",
        "prediction": "MALICIOUS",
        "verdict_level": "HIGH_RISK",
        "verdict_title": "HIGH RISK",
        "risk_score": 0.85,
        "risk_score_percentage": 85,
        "apk_metadata": {
            "package_name": f"com.threat.{unique_marker}",
            "sha256": "1" * 64
        },
        "permission_analysis": {"summary": {"total": 10, "high_risk_count": 3}},
        "virustotal": {"detection_ratio": "12/70"}
    }
    save_scan_record(data)

    # Search by package
    search_results = search_scan_history(unique_marker)
    assert len(search_results) >= 1
    assert any(r["scan_id"] == scan_id for r in search_results)

    # Pagination
    items, total = get_scan_history(page=1, page_size=5)
    assert total >= 1
    assert len(items) <= 5

    # Cleanup
    delete_scan_record(scan_id)


def test_history_statistics():
    """Verify aggregated stats counting."""
    stats = get_history_statistics()
    assert "total_scans" in stats
    assert "likely_safe" in stats
    assert "needs_caution" in stats
    assert "high_risk" in stats
    assert stats["total_scans"] >= 0


def test_report_rehydration_from_database():
    """
    Verify report download endpoint falls back to database when report_id
    is not present in the in-memory REPORTS_CACHE.
    """
    client = TestClient(main_app.app)
    rehydrate_id = "rehyd_" + str(uuid.uuid4())[:6]

    data = {
        "report_id": rehydrate_id,
        "filename": "rehydrate_test.apk",
        "prediction": "BENIGN",
        "verdict_level": "LIKELY_SAFE",
        "verdict_title": "LIKELY SAFE",
        "verdict_badge": "🟢 LIKELY SAFE",
        "risk_score": 0.05,
        "risk_score_percentage": 5,
        "model_confidence_percentage": 95,
        "threshold": 0.50,
        "top_risk_factors": [],
        "explanation": "App appears benign.",
        "apk_metadata": {
            "package_name": "com.rehydrate.test",
            "app_name": "RehydrateApp",
            "version_name": "1.0",
            "version_code": 1,
            "sha256": "3" * 64,
            "file_size_human": "2.4 MB",
            "permissions": ["android.permission.INTERNET"],
            "activities": ["MainActivity"]
        },
        "permission_analysis": {
            "summary": {"total": 1, "critical_count": 0, "high_count": 0, "medium_count": 0, "low_count": 1},
            "smart_categories": {},
            "most_suspicious": [],
            "permissions_detail": []
        },
        "family_analysis": {
            "likely_category": "BENIGN",
            "specific_malware_type": "Benign Software",
            "observed_capabilities": []
        },
        "ai_explanation": {
            "security_result": "LOW CONCERN",
            "why": "No threat indicators found.",
            "what_we_found": [],
            "what_does_this_mean": "Safe.",
            "what_should_i_do": "Safe to install.",
            "technical_analysis": {}
        },
        "virustotal": {
            "status": "found",
            "detection_ratio": "0/72",
            "summary": "Clean."
        }
    }

    # Save to SQLite database
    save_scan_record(data)

    # Ensure it's NOT in memory cache
    if rehydrate_id in main_app.REPORTS_CACHE:
        del main_app.REPORTS_CACHE[rehydrate_id]

    # Now request HTML report via API endpoint
    resp_html = client.get(f"/api/report/{rehydrate_id}/html")
    assert resp_html.status_code == 200
    assert "APKDefender" in resp_html.text
    assert "rehydrate_test.apk" in resp_html.text

    # Request PDF report via API endpoint
    resp_pdf = client.get(f"/api/report/{rehydrate_id}/pdf")
    assert resp_pdf.status_code == 200
    assert resp_pdf.headers["content-type"] == "application/pdf"
    assert resp_pdf.content.startswith(b"%PDF")

    # Cleanup
    delete_scan_record(rehydrate_id)
