"""
FastAPI Web Application: app.py
Serves the web interface and API for uploading real Android APK files,
extracting static features via Androguard, and displaying:
1. Permission Security Analysis (Smart 5-category analysis + abuse vectors)
2. Pluggable Malware Family Classification (ML status + Observed indicators)
3. AI-Generated Security Explanation (evidence-bound reasoning)
4. Downloadable APK Security Reports (HTML & PDF)
5. Upgraded Security Analysis Dashboard (v2.0 with VirusTotal, Batch Scanner, Scan History)

Usage:
    python app.py
"""

import os
import sys
import uuid
import shutil
import tempfile
import traceback
import csv
import io
import datetime
from typing import Dict, Any, List, Optional
from contextlib import asynccontextmanager

import uvicorn
from fastapi import FastAPI, File, UploadFile, HTTPException, Response, Form, Body, Query
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from pathlib import Path
from dotenv import load_dotenv

# Load environment configuration from project root
_APP_DIR = Path(__file__).resolve().parent
_ENV_FILE = _APP_DIR / ".env"
if _ENV_FILE.exists():
    load_dotenv(dotenv_path=_ENV_FILE, override=False)
else:
    load_dotenv(override=False)

from src.features.apk_extractor import extract_features_from_apk
from src.features.permission_analyzer import analyze_apk_permissions
from src.inference.predict import analyze_features
from src.inference.family_classifier import analyze_malware_family
from src.explainability.security_explainer import generate_ai_security_explanation
from src.reporting.report_generator import generate_html_report, generate_pdf_report
from src.services.virustotal import get_virustotal_service
from src.services.batch_scanner import get_batch_scanner
from src.database.session import init_db
from src.database.history_service import (
    save_scan_record,
    get_scan_history,
    get_scan_by_id,
    get_scan_by_hash,
    search_scan_history,
    delete_scan_record,
    get_history_statistics,
    get_scans_by_batch
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Initialize SQLite database tables on startup
    init_db()
    yield


app = FastAPI(
    title="APKDefender — AI-Powered Android APK Security & Malware Analysis",
    description="Production-grade APK malware detection API and Security Dashboard",
    version="2.0.0",
    lifespan=lifespan
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"]
)

# Startup event fallback
@app.on_event("startup")
def on_startup():
    init_db()


TEMPLATES_DIR = os.path.join(os.path.dirname(__file__), "templates")

# In-memory LRU-style report cache (stores up to 100 recent analyses)
REPORTS_CACHE: Dict[str, Dict[str, Any]] = {}
MAX_CACHE_SIZE = 100


def _cache_report(report_id: str, report_data: Dict[str, Any]):
    global REPORTS_CACHE
    if len(REPORTS_CACHE) >= MAX_CACHE_SIZE:
        # Evict oldest entry
        first_key = next(iter(REPORTS_CACHE))
        del REPORTS_CACHE[first_key]
    REPORTS_CACHE[report_id] = report_data


@app.get("/", response_class=HTMLResponse)
async def serve_ui():
    """Serves the main web dashboard."""
    index_path = os.path.join(TEMPLATES_DIR, "index.html")
    if not os.path.exists(index_path):
        raise HTTPException(status_code=404, detail="Template index.html not found.")
    with open(index_path, "r", encoding="utf-8") as f:
        return f.read()


def perform_apk_analysis(apk_path: str, filename: str, scan_type: str = "single", batch_id: Optional[str] = None) -> Dict[str, Any]:
    """
    Extracts static features from an APK, runs ML Extra Trees inference,
    smart permission analysis, malware family evaluation, AI explanation,
    and queries VirusTotal by SHA-256 file reputation.
    Returns the unified analysis result dictionary, caches it, and persists to scan history.
    """
    print(f"\n[+] Processing APK: {filename}")
    print("[+] Extracting APK features with Androguard...")
    feature_dict, metadata_dict = extract_features_from_apk(apk_path)
    print(f"[+] Extraction complete. Found {len(metadata_dict.get('permissions', []))} permissions, {len(metadata_dict.get('activities', []))} activities.")
    
    # 1. ML Model Inference & SHAP Explainability
    print("[+] Running Extra Trees inference & SHAP explainability...")
    inference_result = analyze_features(feature_dict)
    print(f"[+] Verdict: {inference_result['prediction']} | Risk Score: {inference_result['risk_score_percentage']}%")
    
    # 2. Smart Permission Security Analysis (5 Categories + Suspicious Combinations)
    print("[+] Running Smart Permission Security Analysis...")
    permission_analysis = analyze_apk_permissions(
        metadata_dict.get("permissions", []),
        apk_context=metadata_dict
    )
    print(f"[+] Permission analysis: {permission_analysis['summary']['critical_count']} Critical, {permission_analysis['summary']['high_count']} High.")

    # 3. Malware Family Classification & Observed Indicators
    print("[+] Evaluating Malware Family & Observed Threat Indicators...")
    family_analysis = analyze_malware_family(
        input_vector=None,  # Handled inside if family model is loaded
        feature_dict=feature_dict,
        metadata_dict=metadata_dict,
        binary_prediction=inference_result["prediction"],
        binary_confidence=inference_result["risk_score"]
    )
    print(f"[+] Family status: {family_analysis['likely_category']}")

    # 4. AI-Generated Security Explanation
    print("[+] Synthesizing AI Security Explanation...")
    ai_explanation = generate_ai_security_explanation(
        inference_result=inference_result,
        permission_analysis=permission_analysis,
        family_analysis=family_analysis,
        metadata_dict=metadata_dict,
        feature_dict=feature_dict
    )

    # 5. External Threat Intelligence via VirusTotal (SHA-256 Lookup Only)
    print("[+] Checking VirusTotal file reputation...")
    sha256 = metadata_dict.get("sha256", "")
    if sha256:
        vt_service = get_virustotal_service()
        virustotal_data = vt_service.lookup_sha256(sha256)
    else:
        virustotal_data = {
            "configured": False,
            "status": "skipped",
            "status_label": "No SHA-256 available",
            "detection_ratio": "N/A",
            "positives": 0,
            "total": 0,
            "reputation_score": 0,
            "permalink": "",
            "scan_date": "",
            "summary": "No hash computed.",
            "detections": []
        }
    print(f"[+] VirusTotal status: {virustotal_data.get('status')} | Detection: {virustotal_data.get('detection_ratio', 'N/A')}")

    # 6. Generate Unique Report ID and Cache Analysis
    report_id = str(uuid.uuid4())[:8]
    
    unified_result = {
        "report_id": report_id,
        "filename": filename,
        "status": "completed",
        "prediction": inference_result["prediction"],
        "raw_prediction": inference_result.get("raw_prediction", inference_result["prediction"]),
        "verdict_level": inference_result.get("verdict_level", "LIKELY_SAFE"),
        "verdict_title": inference_result.get("verdict_title", "LIKELY SAFE"),
        "verdict_badge": inference_result.get("verdict_badge", "🟢 LIKELY SAFE"),
        "malware_likelihood": inference_result.get("malware_likelihood", inference_result["risk_score"]),
        "malware_likelihood_percentage": inference_result.get("malware_likelihood_percentage", inference_result["risk_score_percentage"]),
        "benign_likelihood_percentage": inference_result.get("benign_likelihood_percentage", 100 - inference_result["risk_score_percentage"]),
        "model_confidence_percentage": inference_result.get("model_confidence_percentage", 100 - inference_result["risk_score_percentage"]),
        "risk_score": inference_result["risk_score"],
        "risk_score_percentage": inference_result["risk_score_percentage"],
        "threshold": inference_result["threshold"],
        "feature_coverage_percentage": inference_result.get("feature_coverage_percentage", 100.0),
        "compatibility_level": inference_result.get("compatibility_level", "HIGH"),
        "is_inconclusive": inference_result.get("is_inconclusive", False),
        "ml_status": inference_result.get("ml_status", "CONFIDENT"),
        "confidence_warning": inference_result.get("confidence_warning", ""),
        "contract_audit": inference_result.get("contract_audit", {}),
        "user_friendly_factors": inference_result.get("user_friendly_factors", []),
        "top_risk_factors": inference_result["top_risk_factors"],
        "explanation": inference_result["explanation"],
        "model_name": inference_result.get("model_name", "Extra Trees Classifier"),
        "features_used": inference_result.get("features_used", 200),
        "apk_metadata": metadata_dict,
        "permission_analysis": permission_analysis,
        "family_analysis": family_analysis,
        "ai_explanation": ai_explanation,
        "virustotal": virustotal_data
    }

    # Cache for instant report downloads
    _cache_report(report_id, unified_result)

    # Persist scan record to SQLite database
    try:
        save_scan_record(unified_result, scan_type=scan_type, batch_id=batch_id)
    except Exception as db_err:
        print(f"[-] Warning: Failed to persist scan record to database: {db_err}")

    return unified_result


# ==============================================================================
# SYSTEM HEALTH & MODEL INFORMATION ENDPOINTS
# ==============================================================================

@app.get("/api/health")
async def get_health():
    """
    Genuine health status endpoint.
    Verifies backend availability, ML model readiness, SQLite database connectivity,
    and external service (VirusTotal) configuration.
    Returns HTTP 200 if all core services are operational, or HTTP 503 if degraded.
    """
    is_healthy = True
    services_status = {}

    # 1. ML Model Inference Engine Check
    try:
        from src.inference.predict import get_inference_engine
        engine = get_inference_engine()
        if engine.model is not None and engine.schema is not None:
            services_status["ml_model"] = {
                "status": "ready",
                "model_name": engine.metadata.get("model_name", "Extra Trees"),
                "features_contract_count": len(engine.schema.get("feature_order", [])),
                "decision_threshold": float(engine.threshold)
            }
        else:
            services_status["ml_model"] = {"status": "not_loaded", "error": "Model or schema is None"}
            is_healthy = False
    except Exception as me:
        services_status["ml_model"] = {"status": "error", "error": str(me)}
        is_healthy = False

    # 2. Database Connectivity Check
    try:
        from src.database.session import engine as db_engine
        from sqlalchemy import text
        with db_engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        services_status["database"] = {
            "status": "connected",
            "type": "sqlite"
        }
    except Exception as dbe:
        services_status["database"] = {"status": "error", "error": str(dbe)}
        is_healthy = False

    # 3. VirusTotal Service Configuration Check
    try:
        vt = get_virustotal_service()
        services_status["virustotal"] = {
            "status": "configured" if vt.has_api_key else "not_configured"
        }
    except Exception as vte:
        services_status["virustotal"] = {"status": "error", "error": str(vte)}

    health_payload = {
        "status": "healthy" if is_healthy else "unhealthy",
        "app_name": "APKDefender",
        "version": "2.0.0",
        "backend": "FastAPI",
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "services": services_status
    }

    if not is_healthy:
        return JSONResponse(status_code=503, content=health_payload)
    return JSONResponse(content=health_payload)


@app.get("/api/models")
async def get_models():
    """
    Returns actual ML model metadata, architecture details, supported classes,
    decision threshold, and training dataset configuration.
    """
    try:
        from src.inference.predict import get_inference_engine
        engine = get_inference_engine()

        meta = dict(engine.metadata) if engine.metadata else {}
        feature_order = engine.schema.get("feature_order", []) if engine.schema else []
        feature_count = len(feature_order) if feature_order else meta.get("selected_feature_count", 200)

        classes = ["BENIGN", "MALICIOUS"]
        if engine.model is not None and hasattr(engine.model, "classes_"):
            classes = ["BENIGN" if c == 0 else "MALICIOUS" if c == 1 else str(c) for c in engine.model.classes_]

        model_entry = {
            "model_name": meta.get("model_name", "Extra Trees"),
            "model_type": "ExtraTreesClassifier (Binary Ensemble)",
            "model_version": meta.get("model_version", "1.0.0"),
            "status": "ready" if engine.model is not None else "unavailable",
            "supported_classes": classes,
            "feature_count": feature_count,
            "decision_threshold": float(engine.threshold),
            "dataset_name": meta.get("dataset_name", "CICMalDroid 2020"),
            "training_samples": meta.get("training_samples", 8118),
            "total_dataset_samples": meta.get("total_dataset_samples", 11598),
            "brier_score": meta.get("brier_score", 0.0236),
            "training_date": meta.get("training_date", "2026-09-21 17:55:55"),
            "cv_strategy": meta.get("cv_strategy", "5-Fold Stratified K-Fold")
        }

        return JSONResponse(content={
            "status": "success",
            "active_model": model_entry,
            "models": [model_entry],
            "total_models": 1
        })
    except Exception as e:
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=f"Failed to load model metadata: {str(e)}")


@app.post("/api/analyze")
async def analyze_apk(file: UploadFile = File(...)):
    """
    Accepts an uploaded .apk file, extracts static features using Androguard,
    runs inference through the trained Extra Trees model, analyzes permissions,
    evaluates malware family indicators, queries VirusTotal, and returns full analysis.
    """
    if not file.filename.lower().endswith(".apk"):
        raise HTTPException(status_code=400, detail="Invalid file format. Please upload an Android .apk file.")

    temp_dir = tempfile.mkdtemp()
    temp_path = os.path.join(temp_dir, file.filename)
    
    try:
        with open(temp_path, "wb") as buffer:
            shutil.copyfileobj(file.file, buffer)
            
        unified_result = perform_apk_analysis(temp_path, file.filename, scan_type="single")
        return JSONResponse(content=unified_result)
        
    except Exception as e:
        print(f"[-] Analysis error: {e}")
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=f"Failed to analyze APK: {str(e)}")
        
    finally:
        try:
            shutil.rmtree(temp_dir)
        except Exception:
            pass


# ==============================================================================
# BATCH SCANNING ENDPOINTS
# ==============================================================================

@app.post("/api/analyze/batch")
async def analyze_batch_apks(files: List[UploadFile] = File(...)):
    """
    Accepts up to 10 APK files, executes sequential analysis with error isolation,
    persists records to SQLite history, and returns summary metrics and individual results.
    """
    scanner = get_batch_scanner()
    try:
        result = scanner.process_batch(files, perform_apk_analysis)
        return JSONResponse(content=result)
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as e:
        print(f"[-] Batch analysis error: {e}")
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=f"Batch scan failed: {str(e)}")


@app.get("/api/analyze/batch/{batch_id}/csv")
async def download_batch_csv(batch_id: str):
    """Generates and serves a summary CSV for a completed batch scan."""
    records = get_scans_by_batch(batch_id)
    if not records:
        raise HTTPException(status_code=404, detail=f"No scan records found for batch '{batch_id}'.")

    scanner = get_batch_scanner()
    csv_content = scanner.generate_csv_summary(records)
    filename = f"apkdefender_batch_{batch_id}.csv"
    return Response(
        content=csv_content,
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'}
    )


# ==============================================================================
# SCAN HISTORY ENDPOINTS
# ==============================================================================

@app.get("/api/history")
async def get_history(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    prediction: Optional[str] = Query(None),
    verdict_level: Optional[str] = Query(None),
    status: Optional[str] = Query(None)
):
    """Returns paginated scan history with optional filters."""
    items, total_count = get_scan_history(
        page=page,
        page_size=page_size,
        prediction=prediction,
        verdict_level=verdict_level,
        status=status
    )
    total_pages = (total_count + page_size - 1) // page_size if total_count > 0 else 1
    return {
        "items": items,
        "total": total_count,
        "page": page,
        "page_size": page_size,
        "total_pages": total_pages
    }


@app.get("/api/history/stats")
async def get_history_stats():
    """Returns aggregated scan history statistics."""
    stats = get_history_statistics()
    return JSONResponse(content=stats)


@app.get("/api/history/search")
async def search_history(q: str = Query(..., min_length=1), limit: int = Query(50, ge=1, le=100)):
    """Searches scan history by filename, package name, or SHA-256 hash."""
    results = search_scan_history(q, limit=limit)
    return JSONResponse(content={"items": results, "total": len(results)})


@app.get("/api/history/{scan_id}")
async def get_history_item(scan_id: str):
    """Retrieves full analysis result for a specific scan ID."""
    record = get_scan_by_id(scan_id)
    if not record:
        raise HTTPException(status_code=404, detail="Scan record not found.")
    return JSONResponse(content=record)


@app.delete("/api/history/{scan_id}")
async def delete_history_item(scan_id: str):
    """Deletes a scan record from the history database."""
    success = delete_scan_record(scan_id)
    if not success:
        raise HTTPException(status_code=404, detail="Scan record not found or could not be deleted.")
    return JSONResponse(content={"success": True, "message": f"Scan '{scan_id}' successfully deleted."})


# ==============================================================================
# VIRUSTOTAL STANDALONE LOOKUP
# ==============================================================================

@app.get("/api/virustotal/{sha256}")
async def check_virustotal_hash(sha256: str):
    """Directly queries VirusTotal by SHA-256 file hash without uploading an APK."""
    cleaned_hash = sha256.strip().lower()
    if len(cleaned_hash) != 64:
        raise HTTPException(status_code=400, detail="Invalid SHA-256 hash format. Must be a 64-character hexadecimal string.")
    
    vt_service = get_virustotal_service()
    result = vt_service.lookup_sha256(cleaned_hash)
    return JSONResponse(content=result)


# ==============================================================================
# REPORT GENERATION & DOWNLOAD ENDPOINTS
# ==============================================================================

@app.get("/api/report/{report_id}/html")
async def download_html_report(report_id: str):
    """Generates and serves a standalone downloadable HTML report (with DB rehydration fallback)."""
    analysis_data = REPORTS_CACHE.get(report_id)
    if not analysis_data:
        db_record = get_scan_by_id(report_id)
        if db_record and isinstance(db_record, dict) and "apk_metadata" in db_record:
            analysis_data = db_record
            _cache_report(report_id, analysis_data)
            
    if not analysis_data:
        raise HTTPException(status_code=404, detail="Report ID not found or expired. Please re-analyze the APK.")
    
    html_content = generate_html_report(analysis_data)
    filename = f"security_report_{analysis_data.get('filename', 'apk')}_{report_id}.html"
    
    return Response(
        content=html_content,
        media_type="text/html",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'}
    )


@app.get("/api/report/{report_id}/pdf")
async def download_pdf_report(report_id: str):
    """Generates and serves a downloadable PDF report (with DB rehydration fallback)."""
    analysis_data = REPORTS_CACHE.get(report_id)
    if not analysis_data:
        db_record = get_scan_by_id(report_id)
        if db_record and isinstance(db_record, dict) and "apk_metadata" in db_record:
            analysis_data = db_record
            _cache_report(report_id, analysis_data)

    if not analysis_data:
        raise HTTPException(status_code=404, detail="Report ID not found or expired. Please re-analyze the APK.")
    
    try:
        pdf_bytes = generate_pdf_report(analysis_data)
        filename = f"security_report_{analysis_data.get('filename', 'apk')}_{report_id}.pdf"
        
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'}
        )
    except Exception as e:
        print(f"[-] PDF generation error: {e}")
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=f"Failed to generate PDF report: {str(e)}")


if __name__ == "__main__":
    print("Starting APKDefender — AI-Powered Android APK Security & Malware Analysis Web Server on http://127.0.0.1:8000 ...")
    uvicorn.run("app:app", host="127.0.0.1", port=8000, reload=False)
