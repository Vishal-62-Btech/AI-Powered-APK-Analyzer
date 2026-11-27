"""
Module: src.database.models
SQLAlchemy ORM model for storing APK scan history and analysis results.
"""

import datetime
from sqlalchemy import Column, Integer, String, Float, Boolean, Text, DateTime
from sqlalchemy.orm import declarative_base

Base = declarative_base()


class ScanRecord(Base):
    """Stores full historical record of single and batch APK analyses."""
    __tablename__ = "scan_history"

    id = Column(Integer, primary_key=True, autoincrement=True)
    scan_id = Column(String(64), unique=True, index=True, nullable=False)
    filename = Column(String(255), index=True, nullable=False)
    sha256 = Column(String(64), index=True, nullable=False)
    file_size_bytes = Column(Integer, default=0)
    file_size_human = Column(String(32), default="N/A")
    package_name = Column(String(255), default="Unknown")
    app_name = Column(String(255), default="Unknown")

    # ML Predictions & Risk
    prediction = Column(String(32), index=True, nullable=False)
    raw_prediction = Column(String(32), default="BENIGN")
    verdict_level = Column(String(32), index=True, default="LIKELY_SAFE")
    verdict_title = Column(String(100), default="LIKELY SAFE")
    risk_score = Column(Float, default=0.0)
    risk_score_percentage = Column(Integer, default=0)
    model_confidence_percentage = Column(Integer, default=100)
    feature_coverage_percentage = Column(Float, default=100.0)
    compatibility_level = Column(String(32), default="HIGH")
    is_inconclusive = Column(Boolean, default=False)

    # Permission Summary
    total_permissions = Column(Integer, default=0)
    sensitive_permissions_count = Column(Integer, default=0)

    # Serialized JSON blobs
    virustotal_summary_json = Column(Text, default="{}")
    permission_summary_json = Column(Text, default="{}")
    full_result_json = Column(Text, default="{}")

    # Metadata & Tracking
    scan_timestamp = Column(DateTime, default=datetime.datetime.utcnow, index=True)
    scan_type = Column(String(16), default="single")  # "single" or "batch"
    batch_id = Column(String(64), nullable=True, index=True)
    status = Column(String(32), default="completed")  # "completed" or "failed"
    error_message = Column(Text, nullable=True)

    def to_summary_dict(self) -> dict:
        """Lightweight dictionary for tabular history views."""
        return {
            "id": self.id,
            "scan_id": self.scan_id,
            "filename": self.filename,
            "sha256": self.sha256,
            "file_size_human": self.file_size_human,
            "package_name": self.package_name,
            "app_name": self.app_name,
            "prediction": self.prediction,
            "verdict_level": self.verdict_level,
            "verdict_title": self.verdict_title,
            "risk_score_percentage": self.risk_score_percentage,
            "model_confidence_percentage": self.model_confidence_percentage,
            "feature_coverage_percentage": self.feature_coverage_percentage,
            "is_inconclusive": self.is_inconclusive,
            "total_permissions": self.total_permissions,
            "sensitive_permissions_count": self.sensitive_permissions_count,
            "scan_timestamp": self.scan_timestamp.strftime("%Y-%m-%d %H:%M:%S") if self.scan_timestamp else "N/A",
            "scan_type": self.scan_type,
            "batch_id": self.batch_id,
            "status": self.status,
            "error_message": self.error_message
        }
