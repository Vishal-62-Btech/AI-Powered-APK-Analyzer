"""
Module: src.database.history_service
Data access layer and business logic for managing scan history.
"""

import json
import datetime
from typing import Dict, Any, List, Optional, Tuple
from sqlalchemy import or_, desc, func
from sqlalchemy.orm import Session
from src.database.session import SessionLocal
from src.database.models import ScanRecord


def save_scan_record(
    unified_result: Dict[str, Any],
    scan_type: str = "single",
    batch_id: Optional[str] = None,
    db: Optional[Session] = None
) -> ScanRecord:
    """
    Persists a completed APK analysis result into the database.
    """
    should_close = False
    if db is None:
        db = SessionLocal()
        should_close = True

    try:
        scan_id = unified_result.get("report_id") or unified_result.get("scan_id")
        meta = unified_result.get("apk_metadata", {})
        perm_res = unified_result.get("permission_analysis", {})
        perm_sum = perm_res.get("summary", {})
        vt_res = unified_result.get("virustotal", {})

        record = db.query(ScanRecord).filter(ScanRecord.scan_id == str(scan_id)).first()
        if not record:
            record = ScanRecord(scan_id=str(scan_id))
            db.add(record)

        record.filename = str(unified_result.get("filename", "unknown.apk"))
        record.sha256 = str(meta.get("sha256", unified_result.get("sha256", "N/A")))
        record.file_size_bytes = int(meta.get("file_size_bytes", 0))
        record.file_size_human = str(meta.get("file_size_human", "N/A"))
        record.package_name = str(meta.get("package_name", "Unknown"))
        record.app_name = str(meta.get("app_name", "Unknown"))
        record.prediction = str(unified_result.get("prediction", "UNKNOWN"))
        record.raw_prediction = str(unified_result.get("raw_prediction", unified_result.get("prediction", "UNKNOWN")))
        record.verdict_level = str(unified_result.get("verdict_level", "LIKELY_SAFE"))
        record.verdict_title = str(unified_result.get("verdict_title", "LIKELY SAFE"))
        record.risk_score = float(unified_result.get("risk_score", 0.0))
        record.risk_score_percentage = int(unified_result.get("risk_score_percentage", 0))
        record.model_confidence_percentage = int(unified_result.get("model_confidence_percentage", 100))
        record.feature_coverage_percentage = float(unified_result.get("feature_coverage_percentage", 100.0))
        record.compatibility_level = str(unified_result.get("compatibility_level", "HIGH"))
        record.is_inconclusive = bool(unified_result.get("is_inconclusive", False))
        record.total_permissions = int(perm_sum.get("total", meta.get("num_permissions", 0)))
        record.sensitive_permissions_count = int(perm_sum.get("high_risk_count", perm_sum.get("critical_count", 0) + perm_sum.get("high_count", 0)))
        record.virustotal_summary_json = json.dumps(vt_res)
        record.permission_summary_json = json.dumps(perm_sum)
        record.full_result_json = json.dumps(unified_result)
        record.scan_timestamp = datetime.datetime.utcnow()
        record.scan_type = scan_type
        record.batch_id = batch_id
        record.status = str(unified_result.get("status", "completed"))
        record.error_message = unified_result.get("error_message")

        db.commit()
        db.refresh(record)
        return record

    finally:
        if should_close:
            db.close()


def get_scan_history(
    page: int = 1,
    page_size: int = 20,
    prediction: Optional[str] = None,
    verdict_level: Optional[str] = None,
    status: Optional[str] = None,
    db: Optional[Session] = None
) -> Tuple[List[dict], int]:
    """
    Returns paginated list of scans in descending chronological order.
    """
    should_close = False
    if db is None:
        db = SessionLocal()
        should_close = True

    try:
        query = db.query(ScanRecord)

        if prediction and prediction.upper() != "ALL":
            query = query.filter(ScanRecord.prediction == prediction.upper())
        if verdict_level and verdict_level.upper() != "ALL":
            query = query.filter(ScanRecord.verdict_level == verdict_level.upper())
        if status:
            query = query.filter(ScanRecord.status == status)

        total_count = query.count()
        offset = max(0, (page - 1) * page_size)
        records = query.order_by(desc(ScanRecord.scan_timestamp)).offset(offset).limit(page_size).all()

        results = []
        for r in records:
            item = r.to_summary_dict()
            try:
                vt_data = json.loads(r.virustotal_summary_json) if r.virustotal_summary_json else {}
                item["virustotal"] = {
                    "available": vt_data.get("available", False),
                    "status": vt_data.get("status", "api_key_missing"),
                    "detection_ratio": vt_data.get("detection_ratio", "N/A"),
                    "malicious_count": vt_data.get("malicious_count", 0),
                    "total_engines": vt_data.get("total_engines", 0),
                    "permalink": vt_data.get("permalink")
                }
            except Exception:
                item["virustotal"] = {"available": False, "status": "error", "detection_ratio": "N/A"}
            results.append(item)

        return results, total_count

    finally:
        if should_close:
            db.close()


def get_scan_by_id(scan_id: str, db: Optional[Session] = None) -> Optional[dict]:
    """
    Retrieves full unified analysis result for a given scan_id.
    """
    should_close = False
    if db is None:
        db = SessionLocal()
        should_close = True

    try:
        record = db.query(ScanRecord).filter(ScanRecord.scan_id == scan_id).first()
        if not record:
            return None

        # Try to parse full_result_json
        if record.full_result_json:
            try:
                full_dict = json.loads(record.full_result_json)
                return full_dict
            except Exception:
                pass

        # Fallback to summary
        return record.to_summary_dict()

    finally:
        if should_close:
            db.close()


def get_scans_by_batch(batch_id: str, db: Optional[Session] = None) -> List[dict]:
    """
    Retrieves all scan results belonging to a specific batch_id.
    """
    should_close = False
    if db is None:
        db = SessionLocal()
        should_close = True

    try:
        records = db.query(ScanRecord).filter(ScanRecord.batch_id == batch_id).order_by(ScanRecord.id).all()
        results = []
        for r in records:
            if r.full_result_json:
                try:
                    results.append(json.loads(r.full_result_json))
                    continue
                except Exception:
                    pass
            results.append(r.to_summary_dict())
        return results

    finally:
        if should_close:
            db.close()


def get_scan_by_hash(sha256: str, db: Optional[Session] = None) -> Optional[dict]:
    """
    Finds the most recent scan record for a given SHA-256 hash.
    """
    should_close = False
    if db is None:
        db = SessionLocal()
        should_close = True

    try:
        record = db.query(ScanRecord).filter(
            ScanRecord.sha256 == sha256.lower().strip()
        ).order_by(desc(ScanRecord.scan_timestamp)).first()
        
        if not record:
            return None

        if record.full_result_json:
            try:
                return json.loads(record.full_result_json)
            except Exception:
                pass
        return record.to_summary_dict()

    finally:
        if should_close:
            db.close()


def search_scan_history(query_str: str, limit: int = 50, db: Optional[Session] = None) -> List[dict]:
    """
    Searches scan history by filename, package name, or SHA-256 hash.
    """
    should_close = False
    if db is None:
        db = SessionLocal()
        should_close = True

    try:
        q = f"%{query_str.strip()}%"
        records = db.query(ScanRecord).filter(
            or_(
                ScanRecord.filename.ilike(q),
                ScanRecord.package_name.ilike(q),
                ScanRecord.app_name.ilike(q),
                ScanRecord.sha256.ilike(q),
                ScanRecord.scan_id.ilike(q)
            )
        ).order_by(desc(ScanRecord.scan_timestamp)).limit(limit).all()

        results = []
        for r in records:
            item = r.to_summary_dict()
            try:
                vt_data = json.loads(r.virustotal_summary_json) if r.virustotal_summary_json else {}
                item["virustotal"] = {
                    "available": vt_data.get("available", False),
                    "status": vt_data.get("status", "api_key_missing"),
                    "detection_ratio": vt_data.get("detection_ratio", "N/A"),
                    "malicious_count": vt_data.get("malicious_count", 0),
                    "total_engines": vt_data.get("total_engines", 0),
                    "permalink": vt_data.get("permalink")
                }
            except Exception:
                item["virustotal"] = {"available": False, "status": "error", "detection_ratio": "N/A"}
            results.append(item)

        return results

    finally:
        if should_close:
            db.close()


def delete_scan_record(scan_id: str, db: Optional[Session] = None) -> bool:
    """
    Deletes a scan record by scan_id.
    """
    should_close = False
    if db is None:
        db = SessionLocal()
        should_close = True

    try:
        record = db.query(ScanRecord).filter(ScanRecord.scan_id == scan_id).first()
        if not record:
            return False
        db.delete(record)
        db.commit()
        return True

    finally:
        if should_close:
            db.close()


def get_history_statistics(db: Optional[Session] = None) -> Dict[str, Any]:
    """
    Returns aggregate statistics for the history dashboard cards.
    """
    should_close = False
    if db is None:
        db = SessionLocal()
        should_close = True

    try:
        total = db.query(ScanRecord).count()
        safe_count = db.query(ScanRecord).filter(ScanRecord.verdict_level == "LIKELY_SAFE").count()
        caution_count = db.query(ScanRecord).filter(ScanRecord.verdict_level == "NEEDS_CAUTION").count()
        high_risk_count = db.query(ScanRecord).filter(ScanRecord.verdict_level == "HIGH_RISK").count()
        failed_count = db.query(ScanRecord).filter(ScanRecord.status == "failed").count()

        return {
            "total_scans": total,
            "likely_safe": safe_count,
            "needs_caution": caution_count,
            "high_risk": high_risk_count,
            "failed_scans": failed_count
        }

    finally:
        if should_close:
            db.close()
