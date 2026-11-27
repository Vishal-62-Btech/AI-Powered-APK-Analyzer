"""
Module: src.services.batch_scanner
Production batch analysis service for APKDefender 2.0.
Processes multiple APK files sequentially with error isolation, temporary file cleanup,
and per-APK status reporting.
"""

import os
import uuid
import shutil
import tempfile
import traceback
import csv
import io
import datetime
from typing import List, Dict, Any, Optional
from fastapi import UploadFile
from loguru import logger

from src.database.history_service import save_scan_record

DEFAULT_MAX_BATCH_SIZE = int(os.getenv("MAX_BATCH_SIZE", "10"))
DEFAULT_MAX_FILE_SIZE_MB = int(os.getenv("MAX_FILE_SIZE_MB", "60"))
MAX_FILE_BYTES = DEFAULT_MAX_FILE_SIZE_MB * 1024 * 1024


class BatchScannerService:
    """Manages multi-APK batch upload, validation, sequential scanning, and summary generation."""

    def __init__(self, max_batch_size: int = DEFAULT_MAX_BATCH_SIZE, max_file_size_mb: int = DEFAULT_MAX_FILE_SIZE_MB):
        self.max_batch_size = max_batch_size
        self.max_file_size_mb = max_file_size_mb
        self.max_file_bytes = max_file_size_mb * 1024 * 1024

    def validate_batch(self, files: List[UploadFile]) -> Optional[str]:
        """Validates batch file count against configured threshold."""
        if not files or len(files) == 0:
            return "No files were uploaded. Please select at least one .apk file."
        if len(files) > self.max_batch_size:
            return f"Batch upload exceeds maximum limit of {self.max_batch_size} files. Received {len(files)} files."
        return None

    def process_batch(
        self,
        files: List[UploadFile],
        analyze_func  # Callable: perform_apk_analysis(apk_path, filename) -> dict
    ) -> Dict[str, Any]:
        """
        Sequentially executes analysis on all files in the batch.
        Guarantees that a failure in one APK does not stop the overall batch.
        """
        validation_error = self.validate_batch(files)
        if validation_error:
            raise ValueError(validation_error)

        batch_id = str(uuid.uuid4())[:8]
        timestamp_str = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")

        results = []
        success_count = 0
        failed_count = 0
        benign_count = 0
        caution_count = 0
        malicious_count = 0

        logger.info(f"Starting batch analysis [Batch ID: {batch_id}] with {len(files)} APK files.")

        for idx, file in enumerate(files):
            file_name = file.filename or f"unknown_{idx}.apk"
            logger.info(f"Processing batch item [{idx + 1}/{len(files)}]: {file_name}")

            # Validate extension
            if not file_name.lower().endswith(".apk"):
                failed_count += 1
                item_err = {
                    "report_id": str(uuid.uuid4())[:8],
                    "filename": file_name,
                    "status": "failed",
                    "error_message": "Invalid file format: Only .apk files are supported.",
                    "prediction": "INVALID_FORMAT",
                    "verdict_level": "UNKNOWN",
                    "verdict_title": "INVALID FORMAT",
                    "verdict_badge": "⚠️ INVALID FORMAT",
                    "malware_likelihood_percentage": 0,
                    "risk_score_percentage": 0,
                    "total_permissions": 0,
                    "sha256": "N/A"
                }
                results.append(item_err)
                continue

            temp_dir = tempfile.mkdtemp()
            temp_path = os.path.join(temp_dir, file_name)

            try:
                # Save uploaded file to temp directory
                with open(temp_path, "wb") as buffer:
                    shutil.copyfileobj(file.file, buffer)

                # Check file size
                file_size = os.path.getsize(temp_path)
                if file_size > self.max_file_bytes:
                    failed_count += 1
                    item_err = {
                        "report_id": str(uuid.uuid4())[:8],
                        "filename": file_name,
                        "status": "failed",
                        "error_message": f"File size ({file_size / (1024*1024):.1f} MB) exceeds maximum allowed limit of {self.max_file_size_mb} MB.",
                        "prediction": "FILE_TOO_LARGE",
                        "verdict_level": "UNKNOWN",
                        "verdict_title": "FILE TOO LARGE",
                        "verdict_badge": "⚠️ FILE TOO LARGE",
                        "malware_likelihood_percentage": 0,
                        "risk_score_percentage": 0,
                        "total_permissions": 0,
                        "sha256": "N/A"
                    }
                    results.append(item_err)
                    continue

                # Run unified APK analysis pipeline
                analysis_result = analyze_func(temp_path, file_name)
                analysis_result["status"] = "completed"
                analysis_result["batch_id"] = batch_id
                
                # Persist to database
                save_scan_record(analysis_result, scan_type="batch", batch_id=batch_id)

                # Count verdicts
                v_level = analysis_result.get("verdict_level", "LIKELY_SAFE")
                if v_level == "HIGH_RISK" or analysis_result.get("prediction") == "MALICIOUS":
                    malicious_count += 1
                elif v_level == "NEEDS_CAUTION":
                    caution_count += 1
                else:
                    benign_count += 1

                success_count += 1
                results.append(analysis_result)

            except Exception as e:
                failed_count += 1
                logger.error(f"Error analyzing batch item {file_name}: {e}")
                traceback.print_exc()

                fail_id = str(uuid.uuid4())[:8]
                fail_result = {
                    "report_id": fail_id,
                    "filename": file_name,
                    "status": "failed",
                    "error_message": f"Analysis failed: {str(e)}",
                    "prediction": "ERROR",
                    "verdict_level": "UNKNOWN",
                    "verdict_title": "ANALYSIS ERROR",
                    "verdict_badge": "⚠️ ANALYSIS ERROR",
                    "malware_likelihood_percentage": 0,
                    "risk_score_percentage": 0,
                    "total_permissions": 0,
                    "sha256": "N/A"
                }
                # Record failure in database as well
                save_scan_record(fail_result, scan_type="batch", batch_id=batch_id)
                results.append(fail_result)

            finally:
                if os.path.exists(temp_dir):
                    try:
                        shutil.rmtree(temp_dir)
                    except Exception:
                        pass

        logger.info(f"Completed batch {batch_id}: {success_count} succeeded, {failed_count} failed.")

        return {
            "batch_id": batch_id,
            "timestamp": timestamp_str,
            "total_files": len(files),
            "processed_count": len(results),
            "success_count": success_count,
            "failed_count": failed_count,
            "benign_count": benign_count,
            "caution_count": caution_count,
            "malicious_count": malicious_count,
            "results": results
        }

    @staticmethod
    def generate_csv_summary(batch_result_or_items: Any) -> str:
        """Exports batch analysis results as a standard downloadable CSV report."""
        output = io.StringIO()
        writer = csv.writer(output)
        
        # Header
        writer.writerow([
            "Report ID",
            "Filename",
            "Package Name",
            "App Name",
            "SHA-256",
            "Status",
            "ML Prediction",
            "Verdict",
            "Malware Likelihood (%)",
            "Confidence (%)",
            "Feature Coverage (%)",
            "Total Permissions",
            "Sensitive Permissions",
            "VirusTotal Detection Ratio",
            "Error Message"
        ])

        if isinstance(batch_result_or_items, dict):
            items = batch_result_or_items.get("results", [])
        elif isinstance(batch_result_or_items, list):
            items = batch_result_or_items
        else:
            items = []

        for item in items:
            meta = item.get("apk_metadata", {})
            perm_sum = item.get("permission_analysis", {}).get("summary", {})
            vt = item.get("virustotal", {})

            writer.writerow([
                item.get("report_id", "N/A"),
                item.get("filename", "N/A"),
                meta.get("package_name", "N/A"),
                meta.get("app_name", "N/A"),
                meta.get("sha256", item.get("sha256", "N/A")),
                item.get("status", "completed"),
                item.get("prediction", "N/A"),
                item.get("verdict_title", "N/A"),
                item.get("malware_likelihood_percentage", 0),
                item.get("model_confidence_percentage", 0),
                item.get("feature_coverage_percentage", 0),
                perm_sum.get("total", 0),
                perm_sum.get("high_risk_count", perm_sum.get("critical_count", 0) + perm_sum.get("high_count", 0)),
                vt.get("detection_ratio", "N/A"),
                item.get("error_message", "")
            ])

        return output.getvalue()


# Global singleton instance
_batch_scanner: Optional[BatchScannerService] = None

def get_batch_scanner() -> BatchScannerService:
    global _batch_scanner
    if _batch_scanner is None:
        _batch_scanner = BatchScannerService()
    return _batch_scanner
