"""
FastAPI Web Application: app.py
Serves the web interface and API for uploading real Android APK files,
extracting static features via Androguard, and displaying:
1. Permission Security Analysis (Critical, High, Medium, Low with abuse vectors)
2. Pluggable Malware Family Classification (ML status + Observed indicators)
3. AI-Generated Security Explanation (evidence-bound reasoning)
4. Downloadable APK Security Reports (HTML & PDF)
5. Upgraded Security Analysis Dashboard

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

import uvicorn
from fastapi import FastAPI, File, UploadFile, HTTPException, Response, Form, Body
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware

from src.features.apk_extractor import extract_features_from_apk
from src.features.permission_analyzer import analyze_apk_permissions
from src.inference.predict import analyze_features
from src.inference.family_classifier import analyze_malware_family
from src.explainability.security_explainer import generate_ai_security_explanation
from src.reporting.report_generator import generate_html_report, generate_pdf_report

app = FastAPI(
    title="APKDefender — AI-Powered Android APK Security & Malware Analysis",
    description="Production-grade APK malware detection API and Security Dashboard",
    version="2.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"]
)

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


def perform_apk_analysis(apk_path: str, filename: str) -> Dict[str, Any]:
    """
    Extracts static features from an APK, runs ML Extra Trees inference,
    permission analysis, malware family evaluation, and AI explanation.
    Returns the unified analysis result dictionary and caches it for report downloads.
    """
    print(f"\n[+] Processing APK: {filename}")
    print("[+] Extracting APK features with Androguard...")
    feature_dict, metadata_dict = extract_features_from_apk(apk_path)
    print(f"[+] Extraction complete. Found {len(metadata_dict['permissions'])} permissions, {len(metadata_dict['activities'])} activities.")
    
    # 1. ML Model Inference & SHAP Explainability
    print("[+] Running Extra Trees inference & SHAP explainability...")
    inference_result = analyze_features(feature_dict)
    print(f"[+] Verdict: {inference_result['prediction']} | Risk Score: {inference_result['risk_score_percentage']}%")
    
    # 2. Permission Security Analysis
    print("[+] Running Permission Security Analysis...")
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

    # 5. Generate Unique Report ID and Cache Analysis
    report_id = str(uuid.uuid4())[:8]
    
    unified_result = {
        "report_id": report_id,
        "filename": filename,
        "prediction": inference_result["prediction"],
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
        "user_friendly_factors": inference_result.get("user_friendly_factors", []),
        "top_risk_factors": inference_result["top_risk_factors"],
        "explanation": inference_result["explanation"],
        "model_name": inference_result.get("model_name", "Extra Trees Classifier"),
        "features_used": inference_result.get("features_used", 200),
        "apk_metadata": metadata_dict,
        "permission_analysis": permission_analysis,
        "family_analysis": family_analysis,
        "ai_explanation": ai_explanation
    }

    # Cache for report downloads
    _cache_report(report_id, unified_result)
    return unified_result


@app.post("/api/analyze")
async def analyze_apk(file: UploadFile = File(...)):
    """
    Accepts an uploaded .apk file, extracts static features using Androguard,
    runs inference through the trained Extra Trees model, analyzes permissions,
    evaluates malware family indicators, generates AI explanations, and returns full analysis.
    """
    if not file.filename.lower().endswith(".apk"):
        raise HTTPException(status_code=400, detail="Invalid file format. Please upload an Android .apk file.")

    temp_dir = tempfile.mkdtemp()
    temp_path = os.path.join(temp_dir, file.filename)
    
    try:
        with open(temp_path, "wb") as buffer:
            shutil.copyfileobj(file.file, buffer)
            
        unified_result = perform_apk_analysis(temp_path, file.filename)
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


@app.get("/api/report/{report_id}/html")
async def download_html_report(report_id: str):
    """Generates and serves a standalone downloadable HTML report."""
    if report_id not in REPORTS_CACHE:
        raise HTTPException(status_code=404, detail="Report ID not found or expired. Please re-analyze the APK.")
    
    analysis_data = REPORTS_CACHE[report_id]
    html_content = generate_html_report(analysis_data)
    filename = f"security_report_{analysis_data.get('filename', 'apk')}_{report_id}.html"
    
    return Response(
        content=html_content,
        media_type="text/html",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'}
    )


@app.get("/api/report/{report_id}/pdf")
async def download_pdf_report(report_id: str):
    """Generates and serves a downloadable PDF report."""
    if report_id not in REPORTS_CACHE:
        raise HTTPException(status_code=404, detail="Report ID not found or expired. Please re-analyze the APK.")
    
    analysis_data = REPORTS_CACHE[report_id]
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
