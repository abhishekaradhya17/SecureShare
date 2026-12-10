from pathlib import Path

import joblib
import numpy as np
import tensorflow as tf
from ember.features import PEFeatureExtractor
import subprocess
import asyncio
from pypdf import PdfReader
from PIL import Image


AI_DIR = Path(__file__).resolve().parent
MODEL_PATH = AI_DIR / "models" / "ember_mlp.keras"
SCALER_PATH = AI_DIR / "models" / "ember_scaler.joblib"

# Prototype limits; adjust based on your application's upload policy.
MAX_SCAN_SIZE = 100 * 1024 * 1024
MALICIOUS_THRESHOLD = 0.5

_model = None
_scaler = None
_extractor = None


def _load_components():
    """Load the model and feature extractor once per process."""
    global _model, _scaler, _extractor

    if _model is None:
        if not MODEL_PATH.is_file() or not SCALER_PATH.is_file():
            raise FileNotFoundError("AI model or scaler file is missing.")

        _model = tf.keras.models.load_model(MODEL_PATH)
        _scaler = joblib.load(SCALER_PATH)
        _extractor = PEFeatureExtractor(2)

    return _model, _scaler, _extractor


def scan_file(file_path: str | Path) -> dict:
    """Return an AI score for a supported Windows PE executable.

    A low score does not guarantee that a file is safe.
    """
    path = Path(file_path)

    result = {
        "scan_status": "unknown",
        "prediction": None,
        "malicious_probability": None,
        "risk_score": None,
        "message": None,
    }

    try:
        if not path.is_file():
            result["message"] = "File not found."
            return result

        size = path.stat().st_size

        if size == 0:
            result["message"] = "Empty files cannot be scanned."
            return result

        if size > MAX_SCAN_SIZE:
            result["message"] = "File exceeds the AI scanner size limit."
            return result

        # EMBER is designed for Windows PE files, not arbitrary documents.
        with path.open("rb") as file:
            signature = file.read(2)

        if signature != b"MZ":
            result["message"] = (
                "Unsupported file type. This scanner currently supports "
                "Windows PE executables and DLLs only."
            )
            return result

        model, scaler, extractor = _load_components()
        file_bytes = path.read_bytes()

        raw_features = extractor.raw_features(file_bytes)
        features = extractor.process_raw_features(raw_features)

        features = np.asarray(features, dtype=np.float32).reshape(1, -1)

        if features.shape[1] != 2381:
            result["scan_status"] = "scan_error"
            result["message"] = "Unexpected feature count."
            return result

        if not np.isfinite(features).all():
            result["scan_status"] = "scan_error"
            result["message"] = "Invalid feature values."
            return result

        scaled_features = scaler.transform(features)
        probability = float(
            model.predict(scaled_features, verbose=0)[0][0]
        )

        if not np.isfinite(probability) or not 0 <= probability <= 1:
            result["scan_status"] = "scan_error"
            result["message"] = "Model returned an invalid score."
            return result

        prediction = (
            "likely_malicious"
            if probability >= MALICIOUS_THRESHOLD
            else "low_malicious_score"
        )

        result.update({
            "scan_status": "completed",
            "prediction": prediction,
            "malicious_probability": round(probability, 6),
            "risk_score": round(probability * 100, 2),
            "message": (
                "AI screening result only; a low score does not guarantee "
                "that the file is safe."
            ),
        })

        return result

    except Exception:
        # Don't expose internal paths or exception details to API clients.
        result["scan_status"] = "scan_error"
        result["message"] = (
            "The AI scan could not be completed. Do not treat this file "
            "as verified safe."
        )
        return result

CLAMAV_EXE = Path(r"C:\Program Files\ClamAV\clamscan.exe")
CLAMAV_DATABASE = Path(r"C:\Program Files\ClamAV\database")


def scan_with_clamav(file_path: str | Path) -> dict:
    """Scan a file with ClamAV. Never treat scanner errors as clean."""
    path = Path(file_path)

    result = {
        "scan_status": "scan_error",
        "prediction": None,
        "message": None,
    }

    try:
        if not path.is_file():
            result["message"] = "File not found."
            return result

        if not CLAMAV_EXE.is_file() or not CLAMAV_DATABASE.is_dir():
            result["message"] = "ClamAV executable or database is unavailable."
            return result

        completed = subprocess.run(
    [
        str(CLAMAV_EXE),
        f"--database={CLAMAV_DATABASE}",
        "--scan-pdf=yes",
        "--no-summary",
        str(path.resolve()),
    ],
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )

        output = (completed.stdout or "") + "\n" + (completed.stderr or "")

        if completed.returncode == 0:
            result.update({
                "scan_status": "completed",
                "prediction": "no_known_threat_detected",
                "message": "ClamAV did not detect a known threat.",
            })
        elif completed.returncode == 1:
            finding = next(
                (line.strip() for line in output.splitlines()
                 if " FOUND" in line),
                "ClamAV reported a threat.",
            )
            result.update({
                "scan_status": "completed",
                "prediction": "threat_detected",
                "message": finding,
            })
        else:
            result["message"] = (
                "ClamAV could not complete the scan. Do not treat this file "
                "as verified safe."
            )

    except subprocess.TimeoutExpired:
        result["message"] = "ClamAV scan timed out."
    except Exception:
        result["message"] = (
            "ClamAV scan failed. Do not treat this file as verified safe."
        )

    return result


def validate_pdf(file_path: str | Path) -> dict:
    """Validate PDF structure; this is not a malware verdict."""
    path = Path(file_path)

    try:
        if not path.is_file() or path.stat().st_size == 0:
            return {
                "scan_status": "scan_error",
                "message": "PDF is missing or empty.",
            }

        with path.open("rb") as file:
            if file.read(5) != b"%PDF-":
                return {
                    "scan_status": "scan_error",
                    "message": "PDF signature is missing or invalid.",
                }

        reader = PdfReader(str(path), strict=True)

        if reader.is_encrypted:
            return {
                "scan_status": "scan_error",
                "message": "Encrypted PDFs are not supported by this validation policy.",
            }

        # Force page-tree access so malformed structures can be detected.
        page_count = len(reader.pages)

        return {
            "scan_status": "completed",
            "page_count": page_count,
            "message": "PDF structure parsed successfully; this does not prove the file is safe.",
        }

    except Exception:
        return {
            "scan_status": "scan_error",
            "message": "PDF validation failed.",
        }

def validate_image(file_path: str | Path) -> dict:
    """Validate supported image structure; this is not malware detection."""
    path = Path(file_path)
    allowed_formats = {
        ".jpg": "JPEG",
        ".jpeg": "JPEG",
        ".png": "PNG",
    }

    expected_format = allowed_formats.get(path.suffix.lower())

    if expected_format is None:
        return {
            "scan_status": "scan_error",
            "message": "Unsupported image format.",
        }

    try:
        if not path.is_file() or path.stat().st_size == 0:
            return {
                "scan_status": "scan_error",
                "message": "Image is missing or empty.",
            }

        with Image.open(path) as image:
            if image.format != expected_format:
                return {
                    "scan_status": "scan_error",
                    "message": "Image content does not match its extension.",
                }

            image.verify()

        return {
            "scan_status": "completed",
            "format": expected_format,
            "message": "Image structure validated successfully; this does not prove the file is safe.",
        }

    except Exception:
        return {
            "scan_status": "scan_error",
            "message": "Image validation failed.",
        }



def scan_uploaded_file(file_path: str | Path) -> dict:
    """Apply file-type-specific scanning policies."""
    path = Path(file_path)

    clamav = scan_with_clamav(path)

    # A detected threat always takes priority.
    if clamav.get("prediction") == "threat_detected":
        ai = scan_file(path)
        return {
            "overall_status": "threat_detected",
            "clamav_scan": clamav,
            "ember_ai_scan": ai,
            "pdf_validation": None,
            "disclaimer": (
                "Automated screening cannot guarantee that a file is safe."
            ),
        }

    # PDF policy: ClamAV plus structural validation.
    if path.suffix.lower() == ".pdf":
        pdf_validation = validate_pdf(path)

        # EMBER is not applicable to PDFs; do not claim it scanned them.
        ai = {
            "scan_status": "not_applicable",
            "prediction": None,
            "malicious_probability": None,
            "risk_score": None,
            "message": "EMBER supports Windows PE executables and DLLs, not PDFs.",
        }

        if (
            clamav.get("scan_status") == "completed"
            and clamav.get("prediction") == "no_known_threat_detected"
            and pdf_validation.get("scan_status") == "completed"
        ):
            overall_status = "no_known_threat_detected"
        else:
            overall_status = "scan_incomplete"

        return {
            "overall_status": overall_status,
            "clamav_scan": clamav,
            "ember_ai_scan": ai,
            "pdf_validation": pdf_validation,
            "disclaimer": (
                "PDF structural validation is not malware detection. "
                "Automated screening cannot guarantee that a file is safe."
            ),
        }

    if path.suffix.lower() in {".jpg", ".jpeg", ".png"}:
        image_validation = validate_image(path)

        ai = {
            "scan_status": "not_applicable",
            "prediction": None,
            "malicious_probability": None,
            "risk_score": None,
            "message": (
                "EMBER supports Windows PE executables and DLLs, "
                "not images."
            ),
        }

        if (
            clamav.get("scan_status") == "completed"
            and clamav.get("prediction") == "no_known_threat_detected"
            and image_validation.get("scan_status") == "completed"
        ):
            overall_status = "no_known_threat_detected"
        else:
            overall_status = "scan_incomplete"

        return {
            "overall_status": overall_status,
            "clamav_scan": clamav,
            "ember_ai_scan": ai,
            "image_validation": image_validation,
            "pdf_validation": None,
            "disclaimer": (
                "Image structural validation is not malware detection. "
                "Automated screening cannot guarantee that a file is safe."
            ),
        }

    # Non-PDF policy: both ClamAV and EMBER must complete.
    ai = scan_file(path)

    if ai.get("prediction") == "likely_malicious":
        overall_status = "threat_detected"
    elif (
        clamav.get("scan_status") == "completed"
        and clamav.get("prediction") == "no_known_threat_detected"
        and ai.get("scan_status") == "completed"
        and ai.get("prediction") == "low_malicious_score"
    ):
        overall_status = "no_known_threat_detected"
    else:
        overall_status = "scan_incomplete"

    return {
        "overall_status": overall_status,
        "clamav_scan": clamav,
        "ember_ai_scan": ai,
        "pdf_validation": None,
        "disclaimer": (
            "Automated screening cannot guarantee that a file is safe."
        ),
    }
