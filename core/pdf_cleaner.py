"""In-memory metadata inspection and sanitization for PDF documents using pypdf."""

from __future__ import annotations

import io
from typing import Any

from pypdf import PdfReader, PdfWriter
from pypdf.errors import PdfReadError
from pypdf.generic import DictionaryObject

from config import MIME_BY_TYPE
from core import (
    CleanOptions,
    CleanResult,
    InspectionResult,
    MetadataItem,
    ValidationError,
    classify_metadata_tag,
    truncate_value,
)
from core.image_cleaner import parse_xmp_items


def _deref(obj: Any) -> Any:
    try:
        return obj.get_object()
    except Exception:
        return obj


def _strip_dict_tracking_keys(container: Any, seen: set[int], depth: int = 0) -> None:
    """Recursively remove /Metadata and /PieceInfo from PDF dictionaries in memory."""
    if depth > 6:
        return
    obj = _deref(container)
    if not isinstance(obj, DictionaryObject):
        return
    obj_id = id(obj)
    if obj_id in seen:
        return
    seen.add(obj_id)

    for tracking_key in ("/Metadata", "/PieceInfo"):
        if tracking_key in obj:
            del obj[tracking_key]

    # Inspect /Resources -> /XObject / /Font / etc. without traversing /Parent cycles
    if "/Resources" in obj:
        _strip_dict_tracking_keys(obj["/Resources"], seen, depth + 1)
    if "/XObject" in obj:
        xobjs = _deref(obj["/XObject"])
        if isinstance(xobjs, DictionaryObject):
            for val in xobjs.values():
                _strip_dict_tracking_keys(val, seen, depth + 1)


def _count_object_metadata_and_pieceinfo(reader: PdfReader) -> tuple[int, int]:
    """Count object-level /Metadata streams (outside Root) and /PieceInfo blocks."""
    root = _deref(reader.trailer.get("/Root"))
    root_meta_id = id(_deref(root["/Metadata"])) if isinstance(root, DictionaryObject) and "/Metadata" in root else None

    meta_count = 0
    pieceinfo_count = 0
    seen: set[int] = set()

    def _walk(node: Any, depth: int = 0) -> None:
        nonlocal meta_count, pieceinfo_count
        if depth > 6:
            return
        obj = _deref(node)
        if not isinstance(obj, DictionaryObject):
            return
        if id(obj) in seen:
            return
        seen.add(id(obj))

        if "/Metadata" in obj and id(_deref(obj["/Metadata"])) != root_meta_id:
            meta_count += 1
        if "/PieceInfo" in obj:
            pieceinfo_count += 1

        for sub_key in ("/Resources", "/XObject"):
            if sub_key in obj:
                sub = _deref(obj[sub_key])
                if isinstance(sub, DictionaryObject):
                    if sub_key == "/XObject":
                        for child in sub.values():
                            _walk(child, depth + 1)
                    else:
                        _walk(sub, depth + 1)

    if isinstance(root, DictionaryObject):
        if "/PieceInfo" in root:
            pieceinfo_count += 1
        seen.add(id(root))

    for page in reader.pages:
        _walk(page)

    return meta_count, pieceinfo_count


def inspect_pdf(data: bytes) -> InspectionResult:
    """Inspect a PDF document strictly in memory (io.BytesIO) for tracking metadata."""
    items: list[MetadataItem] = []

    try:
        reader = PdfReader(io.BytesIO(data))
    except PdfReadError as exc:
        raise ValidationError("Invalid or corrupted PDF document.") from exc
    except Exception as exc:
        raise ValidationError("Unable to parse PDF document.") from exc

    if reader.is_encrypted:
        raise ValidationError(
            "Password-protected or encrypted PDFs cannot be inspected or sanitized."
        )

    summary = {
        "pages": len(reader.pages),
        "pdf_version": str(reader.pdf_header).lstrip("%"),
        "encrypted": False,
    }

    # 1. Trailer /Info dictionary (Author, Creator, Producer, CreationDate, ModDate, custom keys)
    if reader.metadata:
        for key, value in reader.metadata.items():
            key_name = str(key).lstrip("/")
            val_str = str(value).strip() if value is not None else ""
            if not val_str:
                continue
            cat, risk = classify_metadata_tag(key_name, "PDF-DocInfo")
            items.append(
                MetadataItem(
                    source="PDF-DocInfo",
                    key=key_name,
                    value=truncate_value(val_str),
                    category=cat,
                    risk=risk,
                )
            )

    # 2. Catalog XMP /Metadata XML stream
    root = _deref(reader.trailer.get("/Root"))
    if isinstance(root, DictionaryObject) and "/Metadata" in root:
        try:
            meta_stream = _deref(root["/Metadata"])
            xmp_bytes = meta_stream.get_data()
            items.extend(parse_xmp_items(xmp_bytes, source_label="PDF-XMP"))
        except Exception:
            items.append(
                MetadataItem(
                    source="PDF-XMP",
                    key="CatalogMetadata",
                    value="<unreadable XMP stream>",
                    category="software",
                    risk="medium",
                )
            )

    # 3. Object-level /Metadata and Adobe /PieceInfo
    obj_meta_count, pieceinfo_count = _count_object_metadata_and_pieceinfo(reader)
    if obj_meta_count:
        items.append(
            MetadataItem(
                source="PDF-Objects",
                key="EmbeddedObjectMetadata",
                value=f"{obj_meta_count} object-level XMP stream(s)",
                category="software",
                risk="medium",
            )
        )
    if pieceinfo_count:
        items.append(
            MetadataItem(
                source="PDF-PieceInfo",
                key="ApplicationPrivateData",
                value=f"{pieceinfo_count} private application metadata block(s)",
                category="device",
                risk="high",
            )
        )

    # 4. Page annotations (/Annots) that may leak reviewer names and timestamps
    annot_count = 0
    annot_authors: set[str] = set()
    for page in reader.pages:
        annots = _deref(page.get("/Annots"))
        if isinstance(annots, list):
            for annot_ref in annots:
                annot_count += 1
                annot = _deref(annot_ref)
                if isinstance(annot, DictionaryObject) and "/T" in annot:
                    annot_authors.add(str(annot["/T"]))

    if annot_count:
        author_note = (
            f" (authors: {', '.join(sorted(annot_authors))})" if annot_authors else ""
        )
        items.append(
            MetadataItem(
                source="PDF-Annotations",
                key="Annotations",
                value=truncate_value(f"{annot_count} annotation(s){author_note}"),
                category="identity" if annot_authors else "document",
                risk="high" if annot_authors else "low",
            )
        )

    return InspectionResult(
        file_type="pdf",
        mime_type=MIME_BY_TYPE["pdf"],
        original_size=len(data),
        summary=summary,
        items=items,
    )


def strip_pdf(
    data: bytes,
    clean_filename: str,
    options: CleanOptions | None = None,
) -> CleanResult:
    """Strip DocInfo, XMP, PieceInfo, and optional annotations strictly in memory."""
    opts = options or CleanOptions()
    before = inspect_pdf(data)

    try:
        reader = PdfReader(io.BytesIO(data))
    except PdfReadError as exc:
        raise ValidationError("Invalid or corrupted PDF document.") from exc

    if reader.is_encrypted:
        raise ValidationError(
            "Password-protected or encrypted PDFs cannot be inspected or sanitized."
        )

    writer = PdfWriter()
    seen_objs: set[int] = set()

    # Strip tracking objects on the in-memory reader tree BEFORE add_page()
    # so PdfWriter never clones unreferenced indirect /Metadata, /PieceInfo, or /Annot objects.
    root = _deref(reader.trailer.get("/Root"))
    if isinstance(root, DictionaryObject):
        for key in ("/Metadata", "/PieceInfo"):
            if key in root:
                del root[key]

    for page in reader.pages:
        _strip_dict_tracking_keys(page, seen_objs)
        if opts.strip_pdf_annotations and "/Annots" in page:
            del page["/Annots"]
        added_page = writer.add_page(page)
        _strip_dict_tracking_keys(added_page, seen_objs)

    # Ensure Catalog has no XMP /Metadata or /PieceInfo
    for key in ("/Metadata", "/PieceInfo"):
        if key in writer._root_object:
            del writer._root_object[key]

    # Ensure Writer emits NO /Info dictionary (not even default pypdf Producer)
    writer._info = None

    out_buf = io.BytesIO()
    writer.write(out_buf)
    cleaned_bytes = out_buf.getvalue()

    after = inspect_pdf(cleaned_bytes)
    remaining_tracking = [
        item
        for item in after.items
        if item.source != "PDF-Annotations" or opts.strip_pdf_annotations
    ]
    verified_clean = len(remaining_tracking) == 0

    return CleanResult(
        cleaned_bytes=cleaned_bytes,
        clean_filename=clean_filename,
        mime_type=MIME_BY_TYPE["pdf"],
        original_size=len(data),
        cleaned_size=len(cleaned_bytes),
        before=before,
        after=after,
        verified_clean=verified_clean,
    )
