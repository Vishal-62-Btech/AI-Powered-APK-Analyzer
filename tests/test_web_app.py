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


def test_health_endpoint():
    """Verify that GET /api/health returns genuine backend, ML model, and database status."""
    response = client.get("/api/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["app_name"] == "APKDefender"
    assert data["version"] == "2.0.0"
    assert "services" in data
    assert data["services"]["ml_model"]["status"] == "ready"
    assert data["services"]["ml_model"]["features_contract_count"] == 200
    assert data["services"]["database"]["status"] == "connected"


def test_models_endpoint():
    """Verify that GET /api/models returns actual model metadata from trained model config."""
    response = client.get("/api/models")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "success"
    assert "active_model" in data
    model = data["active_model"]
    assert model["model_name"] == "Extra Trees"
    assert "ExtraTreesClassifier" in model["model_type"]
    assert model["feature_count"] == 200
    assert model["supported_classes"] == ["BENIGN", "MALICIOUS"]
    assert model["status"] == "ready"
    assert model["decision_threshold"] == 0.50

