"""Core metadata inspection, sanitization dispatchers, and magic-byte validation."""

from __future__ import annotations

import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from config import ALLOWED_EXTENSIONS, CANONICAL_EXT_BY_TYPE, MAX_FILE_SIZE_BYTES

_SAFE_STEM_RE = re.compile(r"[^A-Za-z0-9._-]+")


class ValidationError(ValueError):
    """Raised when an uploaded file fails format, size, or magic-byte checks."""


@dataclass(frozen=True)
class CleanOptions:
    """User-configurable sanitization options."""

    strip_icc: bool = False
    strip_pdf_annotations: bool = False
    jpeg_quality: int = 95


@dataclass(frozen=True)
class MetadataItem:
    """Represents a single discovered metadata tag."""

    source: str
    key: str
    value: str
    category: str
    risk: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass
class InspectionResult:
    """Structured metadata inspection report for a single file."""

    file_type: str
    mime_type: str
    original_size: int
    summary: dict[str, Any] = field(default_factory=dict)
    items: list[MetadataItem] = field(default_factory=list)

    @property
    def metadata_count(self) -> int:
        return len(self.items)

    @property
    def high_risk_count(self) -> int:
        return sum(1 for item in self.items if item.risk == "high")

    @property
    def medium_risk_count(self) -> int:
        return sum(1 for item in self.items if item.risk == "medium")

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_type": self.file_type,
            "mime_type": self.mime_type,
            "original_size": self.original_size,
            "summary": self.summary,
            "metadata_count": self.metadata_count,
            "high_risk_count": self.high_risk_count,
            "medium_risk_count": self.medium_risk_count,
            "items": [item.to_dict() for item in self.items],
        }


@dataclass
class CleanResult:
    """Result of stripping metadata from a single file in memory."""

    cleaned_bytes: bytes
    clean_filename: str
    mime_type: str
    original_size: int
    cleaned_size: int
    before: InspectionResult
    after: InspectionResult
    verified_clean: bool

    @property
    def bytes_removed(self) -> int:
        return max(0, self.original_size - self.cleaned_size)


_LOCATION_TOKENS = (
    "gps",
    "latitude",
    "longitude",
    "altitude",
    "location",
    "geotag",
    "city",
    "country",
    "sublocation",
    "province",
    "state",
)

_HIGH_IDENTITY_TOKENS = (
    "author",
    "creator",
    "artist",
    "owner",
    "copyright",
    "by-line",
    "credit",
    "contact",
    "email",
    "company",
    "manager",
    "lastmodifiedby",
    "dc:creator",
    "xpauthor",
    "producer",
)

_HIGH_DEVICE_TOKENS = (
    "serial",
    "makernote",
    "uniqueid",
    "documentid",
    "instanceid",
    "originaldocumentid",
    "hostcomputer",
    "cameraowner",
    "bodyserial",
    "lensserial",
    "internalserial",
    "pieceinfo",
    "javascript",
    "embeddedfile",
)

_TIMESTAMP_TOKENS = (
    "date",
    "time",
    "created",
    "modified",
    "digitized",
    "timecreated",
    "datetime",
    "creationdate",
    "moddate",
)

_DEVICE_SOFT_TOKENS = (
    "make",
    "model",
    "lens",
    "software",
    "creatortool",
    "processing",
    "comment",
    "usercomment",
    "description",
    "imagedescription",
    "xmp",
    "iptc",
    "exif",
    "flash",
    "focal",
    "exposure",
    "iso",
    "aperture",
    "shutter",
    "fnumber",
    "whitebalance",
)


def classify_metadata_tag(key: str, source: str = "") -> tuple[str, str]:
    """Classify a discovered metadata tag into (category, risk_level)."""
    normalized = f"{source} {key}".lower()

    if any(tok in normalized for tok in _LOCATION_TOKENS):
        return ("location", "high")

    if any(tok in normalized for tok in _HIGH_DEVICE_TOKENS):
        return ("device", "high")

    if any(tok in normalized for tok in _HIGH_IDENTITY_TOKENS):
        return ("identity", "high")

    if any(tok in normalized for tok in _TIMESTAMP_TOKENS):
        return ("timestamp", "medium")

    if "icc" in normalized:
        return ("color_profile", "low")

    if any(tok in normalized for tok in _DEVICE_SOFT_TOKENS):
        cat = (
            "software"
            if any(s in normalized for s in ("software", "creatortool", "producer", "processing"))
            else "device"
        )
        return (cat, "medium")

    if any(tok in normalized for tok in ("title", "subject", "keyword", "trapped")):
        return ("document", "medium")

    return ("other", "low")


def truncate_value(value: Any, max_len: int = 220) -> str:
    """Convert a metadata value to a bounded, single-line display string."""
    if isinstance(value, bytes):
        text = value.decode("utf-8", errors="replace")
    else:
        text = str(value)

    text = " ".join(text.split())
    if len(text) > max_len:
        return f"{text[:max_len - 3]}..."
    return text


def detect_file_type_from_bytes(data: bytes) -> str:
    """Detect supported file format exclusively from binary magic bytes."""
    if not data:
        raise ValidationError("Uploaded file is empty.")

    if len(data) > MAX_FILE_SIZE_BYTES:
        raise ValidationError(
            f"File exceeds maximum allowed size of {MAX_FILE_SIZE_BYTES // (1024 * 1024)} MB."
        )

    if data.startswith(b"\xff\xd8\xff"):
        return "jpeg"

    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"

    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"

    header_window = data[:64].lstrip(b"\xef\xbb\xbf \t\r\n")
    if header_window.startswith(b"%PDF-"):
        return "pdf"

    raise ValidationError(
        "Unsupported or unrecognized file signature. Allowed formats: JPG, JPEG, PNG, WebP, PDF."
    )


def validate_upload(data: bytes, filename: str | None = None) -> str:
    """Validate uploaded bytes and optional filename extension against magic bytes."""
    detected = detect_file_type_from_bytes(data)

    if filename:
        ext = Path(filename).suffix.lower()
        if ext and ext not in ALLOWED_EXTENSIONS:
            raise ValidationError(
                f"Unsupported file extension '{ext}'. Allowed: {', '.join(sorted(ALLOWED_EXTENSIONS))}."
            )
        if ext:
            expected_type = "jpeg" if ext in {".jpg", ".jpeg"} else ext.lstrip(".")
            if expected_type != detected:
                raise ValidationError(
                    f"File content ({detected.upper()}) does not match file extension ({ext})."
                )

    return detected


def sanitize_download_filename(original_name: str | None, file_type: str) -> str:
    """Build a safe download filename stripped of directory traversal or control characters."""
    canonical_ext = CANONICAL_EXT_BY_TYPE.get(file_type, "")
    if not original_name:
        return f"zerotrace_clean{canonical_ext}"

    base_name = os.path.basename(original_name.replace("\\", "/"))
    stem = Path(base_name).stem
    orig_ext = Path(base_name).suffix.lower()

    safe_stem = _SAFE_STEM_RE.sub("_", stem).strip("._-")
    if not safe_stem:
        safe_stem = "document"

    out_ext = ".jpeg" if (file_type == "jpeg" and orig_ext == ".jpeg") else canonical_ext
    if safe_stem.lower().endswith("_clean"):
        return f"{safe_stem}{out_ext}"
    return f"{safe_stem}_clean{out_ext}"


def inspect_file(data: bytes, filename: str | None = None) -> tuple[str, InspectionResult]:
    """Validate and inspect metadata for an uploaded file strictly in memory."""
    from core.image_cleaner import inspect_image
    from core.pdf_cleaner import inspect_pdf

    file_type = validate_upload(data, filename)
    if file_type == "pdf":
        return file_type, inspect_pdf(data)
    return file_type, inspect_image(data, file_type)


def strip_file(
    data: bytes,
    filename: str | None = None,
    options: CleanOptions | None = None,
) -> CleanResult:
    """Validate and strip tracking metadata from an uploaded file strictly in memory."""
    from core.image_cleaner import strip_image
    from core.pdf_cleaner import strip_pdf

    file_type = validate_upload(data, filename)
    clean_name = sanitize_download_filename(filename, file_type)
    if file_type == "pdf":
        return strip_pdf(data, clean_name, options)
    return strip_image(data, file_type, clean_name, options)
