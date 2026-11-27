"""
Module: src.services.virustotal
VirusTotal API v3 integration for file reputation checking.
Queries VirusTotal using SHA-256 hash lookup only (no automatic file upload).
Handles rate limits (429), missing keys, not found (404), and network failures gracefully.
"""

import os
import datetime
from pathlib import Path
from typing import Dict, Any, Optional
import httpx
from dotenv import load_dotenv
from loguru import logger

# Robustly find and load .env from project root regardless of working directory
_CURRENT_DIR = Path(__file__).resolve().parent
_PROJECT_ROOT = _CURRENT_DIR.parent.parent
_ENV_FILE = _PROJECT_ROOT / ".env"

if _ENV_FILE.exists():
    load_dotenv(dotenv_path=_ENV_FILE, override=False)
else:
    load_dotenv(override=False)

VIRUSTOTAL_API_URL = "https://www.virustotal.com/api/v3/files"
DEFAULT_TIMEOUT_SECONDS = 8.0


class VirusTotalService:
    """Service client for VirusTotal API v3 file reputation lookups."""

    def __init__(self, api_key: Optional[str] = None):
        self._explicit_key: Optional[str] = api_key
        # In-memory LRU cache to save API quota on repeated lookups
        self._cache: Dict[str, Dict[str, Any]] = {}
        self._log_diagnostic_key_status()

    def _get_api_key(self) -> str:
        """
        Retrieves the VirusTotal API key.
        Checks explicit constructor key first, then re-checks os.environ dynamically.
        Strips whitespace and surrounding quotes if present.
        """
        raw = self._explicit_key if self._explicit_key is not None else os.getenv("VIRUSTOTAL_API_KEY", "")
        clean = (raw or "").strip()
        # Strip surrounding quotes if present (e.g. from KEY = "xxx")
        if (clean.startswith('"') and clean.endswith('"')) or (clean.startswith("'") and clean.endswith("'")):
            clean = clean[1:-1].strip()
        return clean

    @property
    def has_api_key(self) -> bool:
        """Returns True if a valid non-placeholder API key is configured."""
        key = self._get_api_key()
        placeholder_values = ("your_api_key", "your_virustotal_api_key_here", "none", "null", "")
        return bool(key and key.lower() not in placeholder_values)

    def set_api_key(self, api_key: str):
        """Allows dynamic API key update at runtime or during testing."""
        self._explicit_key = api_key
        self._log_diagnostic_key_status()

    def _log_diagnostic_key_status(self):
        """Logs diagnostic status safely without ever exposing the full secret."""
        key = self._get_api_key()
        if self.has_api_key:
            masked = f"{key[:4]}...{key[-4:]}" if len(key) >= 12 else "***"
            logger.info(f"[VirusTotal] Configured: True | Key Length: {len(key)} | Fingerprint: {masked}")
        else:
            logger.info("[VirusTotal] Configured: False (No API key found in VIRUSTOTAL_API_KEY).")

    def _format_result(
        self,
        sha256: str,
        status: str,
        status_message: str,
        available: bool = False,
        malicious: int = 0,
        suspicious: int = 0,
        harmless: int = 0,
        undetected: int = 0,
        total_engines: int = 0,
        reputation: int = 0,
        last_analysis_date: Optional[str] = None,
        tags: Optional[list] = None,
        detections: Optional[list] = None,
        meaningful_name: Optional[str] = None
    ) -> Dict[str, Any]:
        """Formats the standardized VirusTotal response dictionary."""
        detection_ratio = f"{malicious}/{total_engines}" if total_engines > 0 else "N/A"
        permalink = f"https://www.virustotal.com/gui/file/{sha256}" if sha256 and sha256 != "N/A" else None
        
        return {
            "configured": self.has_api_key,
            "available": available,
            "status": status,
            "status_label": status_message,
            "status_message": status_message,
            "summary": status_message,
            "sha256": sha256,
            "positives": malicious,
            "total": total_engines,
            "malicious_count": malicious,
            "suspicious_count": suspicious,
            "harmless_count": harmless,
            "undetected_count": undetected,
            "total_engines": total_engines,
            "detection_ratio": detection_ratio,
            "reputation_score": reputation,
            "permalink": permalink,
            "last_analysis_date": last_analysis_date,
            "tags": tags or [],
            "detections": detections or [],
            "meaningful_name": meaningful_name or "Unknown"
        }

    def lookup_sha256(self, sha256: str) -> Dict[str, Any]:
        """
        Synchronously checks the reputation of an APK by its SHA-256 hash.
        
        Parameters:
        -----------
        sha256 : str
            Hexadecimal SHA-256 checksum of the APK file.
            
        Returns:
        --------
        dict: Standardized VirusTotal summary with detection counts, status, and permalink.
        """
        if not sha256 or sha256 == "N/A" or len(sha256) != 64:
            return self._format_result(
                sha256=sha256,
                status="invalid_hash",
                status_message="Invalid or missing SHA-256 checksum."
            )

        sha256_clean = sha256.lower().strip()

        # Check memory cache first
        if sha256_clean in self._cache:
            return self._cache[sha256_clean]

        # Check for API key presence
        if not self.has_api_key:
            res = self._format_result(
                sha256=sha256_clean,
                status="api_key_missing",
                status_message="VirusTotal API key is not configured. Set VIRUSTOTAL_API_KEY in .env."
            )
            return res

        url = f"{VIRUSTOTAL_API_URL}/{sha256_clean}"
        headers = {
            "x-apikey": self._get_api_key(),
            "Accept": "application/json",
            "User-Agent": "APKDefender/2.0"
        }

        try:
            with httpx.Client(timeout=DEFAULT_TIMEOUT_SECONDS) as client:
                response = client.get(url, headers=headers)

            return self._parse_http_response(response, sha256_clean)

        except httpx.TimeoutException:
            logger.warning(f"[VirusTotal] Lookup timed out for {sha256_clean[:8]}...")
            return self._format_result(
                sha256=sha256_clean,
                status="timeout",
                status_message="VirusTotal API request timed out."
            )
        except Exception as e:
            logger.warning(f"[VirusTotal] Network error for {sha256_clean[:8]}...: {e}")
            return self._format_result(
                sha256=sha256_clean,
                status="network_error",
                status_message=f"Network error querying VirusTotal: {str(e)}"
            )

    async def lookup_sha256_async(self, sha256: str) -> Dict[str, Any]:
        """Asynchronous version of lookup_sha256 for non-blocking FastAPI endpoints."""
        if not sha256 or sha256 == "N/A" or len(sha256) != 64:
            return self._format_result(
                sha256=sha256,
                status="invalid_hash",
                status_message="Invalid or missing SHA-256 checksum."
            )

        sha256_clean = sha256.lower().strip()
        if sha256_clean in self._cache:
            return self._cache[sha256_clean]

        if not self.has_api_key:
            return self._format_result(
                sha256=sha256_clean,
                status="api_key_missing",
                status_message="VirusTotal API key is not configured. Set VIRUSTOTAL_API_KEY in .env."
            )

        url = f"{VIRUSTOTAL_API_URL}/{sha256_clean}"
        headers = {
            "x-apikey": self._get_api_key(),
            "Accept": "application/json",
            "User-Agent": "APKDefender/2.0"
        }

        try:
            async with httpx.AsyncClient(timeout=DEFAULT_TIMEOUT_SECONDS) as client:
                response = await client.get(url, headers=headers)

            return self._parse_http_response(response, sha256_clean)

        except httpx.TimeoutException:
            return self._format_result(
                sha256=sha256_clean,
                status="timeout",
                status_message="VirusTotal API request timed out."
            )
        except Exception as e:
            return self._format_result(
                sha256=sha256_clean,
                status="network_error",
                status_message=f"Network error querying VirusTotal: {str(e)}"
            )

    def _parse_http_response(self, response: httpx.Response, sha256: str) -> Dict[str, Any]:
        """Parses VirusTotal HTTP response according to HTTP status code and schema."""
        if response.status_code == 200:
            try:
                data = response.json().get("data", {})
                attributes = data.get("attributes", {})
                stats = attributes.get("last_analysis_stats", {})
                
                malicious = stats.get("malicious", 0)
                suspicious = stats.get("suspicious", 0)
                harmless = stats.get("harmless", 0)
                undetected = stats.get("undetected", 0)
                total = sum([malicious, suspicious, harmless, undetected])
                
                # Format scan date
                epoch_date = attributes.get("last_analysis_date")
                scan_date_str = None
                if epoch_date:
                    try:
                        scan_date_str = datetime.datetime.fromtimestamp(
                            epoch_date, tz=datetime.timezone.utc
                        ).strftime("%Y-%m-%d %H:%M:%S UTC")
                    except Exception:
                        scan_date_str = str(epoch_date)

                # Extract detections list
                detections_list = []
                analysis_results = attributes.get("last_analysis_results", {})
                for engine_name, engine_data in analysis_results.items():
                    if engine_data.get("category") in ("malicious", "suspicious"):
                        detections_list.append({
                            "engine": engine_name,
                            "category": engine_data.get("category"),
                            "result": engine_data.get("result")
                        })
                        
                if malicious > 0:
                    summary_msg = f"{malicious} of {total} security vendors flagged this APK hash as malicious."
                else:
                    summary_msg = f"Clean across {total} security vendors on VirusTotal."

                res = self._format_result(
                    sha256=sha256,
                    status="found",
                    status_message=summary_msg,
                    available=True,
                    malicious=malicious,
                    suspicious=suspicious,
                    harmless=harmless,
                    undetected=undetected,
                    total_engines=total,
                    reputation=attributes.get("reputation", 0),
                    last_analysis_date=scan_date_str,
                    tags=attributes.get("tags", []),
                    detections=detections_list,
                    meaningful_name=attributes.get("meaningful_name")
                )
                self._cache[sha256] = res
                logger.info(f"[VirusTotal] Hash {sha256[:8]}... found. Consensus: {malicious}/{total} flagged.")
                return res
            except Exception as e:
                logger.error(f"[VirusTotal] Parse error for {sha256[:8]}...: {e}")
                return self._format_result(
                    sha256=sha256,
                    status="parse_error",
                    status_message=f"Failed to parse VirusTotal response: {str(e)}"
                )

        elif response.status_code == 404:
            logger.info(f"[VirusTotal] Hash {sha256[:8]}... not found in database (HTTP 404).")
            res = self._format_result(
                sha256=sha256,
                status="not_found",
                status_message="Not found in VirusTotal. This file hash has not been previously analyzed by VirusTotal engines. This does not mean it is safe.",
                available=True
            )
            self._cache[sha256] = res
            return res

        elif response.status_code == 429:
            logger.warning("[VirusTotal] Rate limit exceeded (HTTP 429).")
            return self._format_result(
                sha256=sha256,
                status="rate_limited",
                status_message="VirusTotal API rate limit reached (Public API is limited to 4 requests/min)."
            )

        elif response.status_code == 401 or response.status_code == 403:
            logger.warning(f"[VirusTotal] Authentication failure (HTTP {response.status_code}): Invalid or unauthorized API key.")
            return self._format_result(
                sha256=sha256,
                status="invalid_api_key",
                status_message="VirusTotal API key is invalid or unauthorized."
            )

        else:
            logger.warning(f"[VirusTotal] Unexpected HTTP {response.status_code}: {response.text[:100]}")
            return self._format_result(
                sha256=sha256,
                status=f"http_error_{response.status_code}",
                status_message=f"VirusTotal returned unexpected status {response.status_code}: {response.text[:150]}"
            )


# Global singleton instance
_vt_service: Optional[VirusTotalService] = None

def get_virustotal_service() -> VirusTotalService:
    global _vt_service
    if _vt_service is None:
        _vt_service = VirusTotalService()
    return _vt_service
