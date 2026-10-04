"""
Unit tests for APK feature extractor and FastAPI web server endpoints.
"""

import os
import pytest
from fastapi.testclient import TestClient
import app as main_app

client = TestClient(main_app.app)

def test_web_ui_endpoint():
    """Verify that GET / returns the HTML dashboard."""
    response = client.get("/")
    assert response.status_code == 200
    assert "APKDefender" in response.text
    assert "Drop your Android APK file here" in response.text

def test_invalid_file_extension_rejected():
    """Verify that uploading a non-APK file returns 400 Bad Request."""
    fake_file = {"file": ("test.txt", b"Hello World", "text/plain")}
    response = client.post("/api/analyze", files=fake_file)
    assert response.status_code == 400
    assert "Invalid file format" in response.json()["detail"]
