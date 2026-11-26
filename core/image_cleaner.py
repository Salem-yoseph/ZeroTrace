"""In-memory metadata inspection and stripping for JPEG, PNG, and WebP images."""

from __future__ import annotations

import io
import struct
import xml.etree.ElementTree as ET
import zlib
from typing import Any

from PIL import ExifTags, Image, ImageOps, PngImagePlugin

from config import MIME_BY_TYPE
from core import (
    CleanOptions,
    CleanResult,
    InspectionResult,
    MetadataItem,
    classify_metadata_tag,
    truncate_value,
)

_IFD_NAMES = {
    ExifTags.IFD.Exif: "EXIF",
    ExifTags.IFD.GPSInfo: "GPS",
    ExifTags.IFD.Interop: "EXIF-Interop",
    ExifTags.IFD.IFD1: "EXIF-Thumbnail",
}

_MAX_XMP_BYTES = 2 * 1024 * 1024
_MAX_ZTXT_DECOMPRESS = 2 * 1024 * 1024

_XMP_NS_MAP = {
    "http://purl.org/dc/elements/1.1/": "dc",
    "http://ns.adobe.com/xap/1.0/": "xmp",
    "http://ns.adobe.com/xap/1.0/mm/": "xmpMM",
    "http://ns.adobe.com/pdf/1.3/": "pdf",
    "http://ns.adobe.com/photoshop/1.0/": "photoshop",
    "http://ns.adobe.com/tiff/1.0/": "tiff",
    "http://ns.adobe.com/exif/1.0/": "exif",
    "http://iptc.org/std/Iptc4xmpCore/1.0/xmlns/": "Iptc4xmpCore",
}


def _rational_to_float(val: Any) -> float | None:
    try:
        return float(val)
    except Exception:
        if isinstance(val, tuple) and len(val) == 2 and val[1]:
            return float(val[0]) / float(val[1])
        return None


def _format_gps_dms(dms: Any, ref: Any) -> str | None:
    if not isinstance(dms, (list, tuple)) or len(dms) != 3:
        return None
    parts = [_rational_to_float(p) for p in dms]
    if any(p is None for p in parts):
        return None
    deg, mins, secs = parts  # type: ignore[misc]
    decimal = deg + (mins / 60.0) + (secs / 3600.0)
    ref_str = str(ref).strip().upper() if ref else ""
    if ref_str in ("S", "W"):
        decimal = -decimal
    return f"{decimal:.6f}° ({deg:.0f}° {mins:.0f}' {secs:.2f}\" {ref_str})".strip()


def parse_xmp_items(xmp_bytes: bytes, source_label: str = "XMP") -> list[MetadataItem]:
    """Safely parse XMP XML packets into MetadataItems without DTD/entity expansion."""
    items: list[MetadataItem] = []
    if not xmp_bytes or len(xmp_bytes) > _MAX_XMP_BYTES:
        return items

    lowered = xmp_bytes[:2048].lower()
    if b"<!doctype" in lowered or b"<!entity" in lowered:
        items.append(
            MetadataItem(
                source=source_label,
                key="RawXMPPacket",
                value=f"<{len(xmp_bytes)} bytes, DTD stripped>",
                category="software",
                risk="medium",
            )
        )
        return items

    text = xmp_bytes.decode("utf-8", errors="replace").strip("\x00 \t\r\n")
    start_idx = text.find("<x:xmpmeta")
    if start_idx == -1:
        start_idx = text.find("<rdf:RDF")
    if start_idx != -1:
        end_tag = "</x:xmpmeta>" if "<x:xmpmeta" in text else "</rdf:RDF>"
        end_idx = text.rfind(end_tag)
        if end_idx != -1:
            text = text[start_idx : end_idx + len(end_tag)]

    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        items.append(
            MetadataItem(
                source=source_label,
                key="RawXMPPacket",
                value=f"<{len(xmp_bytes)} bytes>",
                category="software",
                risk="medium",
            )
        )
        return items

    seen_keys: set[tuple[str, str]] = set()

    def _pretty_tag(tag: str) -> str:
        if tag.startswith("{") and "}" in tag:
            ns, local = tag[1:].split("}", 1)
            prefix = _XMP_NS_MAP.get(ns, ns.rstrip("/").split("/")[-1])
            return f"{prefix}:{local}"
        return tag

    for elem in root.iter():
        tag_name = _pretty_tag(elem.tag)
        if tag_name.endswith((":xmpmeta", ":RDF", ":Description", ":Seq", ":Bag", ":Alt")):
            for attr_k, attr_v in elem.attrib.items():
                pretty_attr = _pretty_tag(attr_k)
                if pretty_attr.endswith((":about", ":parseType")) or not attr_v.strip():
                    continue
                pair = (pretty_attr, attr_v.strip())
                if pair not in seen_keys:
                    seen_keys.add(pair)
                    cat, risk = classify_metadata_tag(pretty_attr, source_label)
                    items.append(
                        MetadataItem(
                            source=source_label,
                            key=pretty_attr,
                            value=truncate_value(attr_v),
                            category=cat,
                            risk=risk,
                        )
                    )
            continue

        if tag_name.endswith(":li"):
            continue

        text_val = (elem.text or "").strip()
        li_vals = [
            (li.text or "").strip()
            for li in elem.findall(".//{http://www.w3.org/1999/02/22-rdf-syntax-ns#}li")
            if (li.text or "").strip()
        ]
        combined = ", ".join(li_vals) if li_vals else text_val
        if combined:
            pair = (tag_name, combined)
            if pair not in seen_keys:
                seen_keys.add(pair)
                cat, risk = classify_metadata_tag(tag_name, source_label)
                items.append(
                    MetadataItem(
                        source=source_label,
                        key=tag_name,
                        value=truncate_value(combined),
                        category=cat,
                        risk=risk,
                    )
                )

    if not items:
        items.append(
            MetadataItem(
                source=source_label,
                key="XMPPacket",
                value=f"<{len(xmp_bytes)} bytes>",
                category="software",
                risk="medium",
            )
        )
    return items


def _scan_jpeg_segments(data: bytes) -> list[MetadataItem]:
    """Scan raw JPEG markers for COM, XMP, IPTC, and non-standard APP segments."""
    items: list[MetadataItem] = []
    if len(data) < 4 or data[:2] != b"\xff\xd8":
        return items

    pos = 2
    n = len(data)
    while pos + 1 < n:
        if data[pos] != 0xFF:
            pos += 1
            continue
        while pos < n and data[pos] == 0xFF:
            pos += 1
        if pos >= n:
            break
        marker = data[pos]
        pos += 1

        if marker in (0xDA, 0xD9):
            break
        if marker == 0x00 or (0xD0 <= marker <= 0xD7) or marker == 0x01:
            continue
        if pos + 2 > n:
            break

        seg_len = struct.unpack(">H", data[pos : pos + 2])[0]
        if seg_len < 2 or pos + seg_len > n:
            break
        payload = data[pos + 2 : pos + seg_len]
        pos += seg_len

        if marker == 0xFE:
            items.append(
                MetadataItem("JPEG-COM", "Comment", truncate_value(payload), "software", "medium")
            )
        elif marker == 0xE1:
            if payload.startswith(b"http://ns.adobe.com/xap/1.0/\x00"):
                xmp_payload = payload[len(b"http://ns.adobe.com/xap/1.0/\x00") :]
                items.extend(parse_xmp_items(xmp_payload, source_label="XMP"))
            elif payload.startswith(b"http://ns.adobe.com/xmp/extension/\x00"):
                items.append(
                    MetadataItem("XMP", "ExtendedXMP", f"<{len(payload)} bytes>", "software", "medium")
                )
        elif marker == 0xED:
            items.append(
                MetadataItem(
                    "IPTC/Photoshop",
                    "APP13_Segment",
                    f"<{len(payload)} bytes of Photoshop/IPTC data>",
                    "identity",
                    "high",
                )
            )
        elif marker == 0xEC:
            items.append(
                MetadataItem("JPEG-APP12", "APP12_Ducky", truncate_value(payload), "software", "medium")
            )
        elif 0xE3 <= marker <= 0xEF and marker != 0xEE:
            items.append(
                MetadataItem(
                    f"JPEG-APP{marker - 0xE0}",
                    "ProprietarySegment",
                    f"<{len(payload)} bytes>",
                    "other",
                    "low",
                )
            )

    return items


def _scan_png_chunks(data: bytes) -> list[MetadataItem]:
    """Scan PNG chunks for tEXt, zTXt, iTXt, eXIf, tIME, and iCCP."""
    items: list[MetadataItem] = []
    if len(data) < 8 or data[:8] != b"\x89PNG\r\n\x1a\n":
        return items

    pos = 8
    n = len(data)
    while pos + 8 <= n:
        chunk_len = struct.unpack(">I", data[pos : pos + 4])[0]
        chunk_type = data[pos + 4 : pos + 8].decode("latin1", errors="replace")
        data_start = pos + 8
        data_end = data_start + chunk_len
        if data_end + 4 > n:
            break
        chunk_data = data[data_start:data_end]
        pos = data_end + 4

        if chunk_type == "tEXt":
            key_b, _, val_b = chunk_data.partition(b"\x00")
            key = key_b.decode("latin1", errors="replace") or "tEXt"
            val = val_b.decode("latin1", errors="replace")
            cat, risk = classify_metadata_tag(key, "PNG-tEXt")
            items.append(MetadataItem("PNG-tEXt", key, truncate_value(val), cat, risk))
        elif chunk_type == "zTXt":
            key_b, _, rest = chunk_data.partition(b"\x00")
            key = key_b.decode("latin1", errors="replace") or "zTXt"
            val_str = f"<{len(chunk_data)} compressed bytes>"
            if len(rest) > 1 and rest[0] == 0:
                try:
                    decomp = zlib.decompressobj().decompress(rest[1:], _MAX_ZTXT_DECOMPRESS)
                    val_str = decomp.decode("latin1", errors="replace")
                except Exception:
                    pass
            cat, risk = classify_metadata_tag(key, "PNG-zTXt")
            items.append(MetadataItem("PNG-zTXt", key, truncate_value(val_str), cat, risk))
        elif chunk_type == "iTXt":
            parts = chunk_data.split(b"\x00", 5)
            key = parts[0].decode("utf-8", errors="replace") if parts else "iTXt"
            if key == "XML:com.adobe.xmp" and len(parts) == 6:
                text_payload = parts[5]
                if len(parts[1]) >= 1 and parts[1][:1] == b"\x01":
                    try:
                        text_payload = zlib.decompressobj().decompress(
                            text_payload, _MAX_ZTXT_DECOMPRESS
                        )
                    except Exception:
                        pass
                items.extend(parse_xmp_items(text_payload, source_label="PNG-XMP"))
            else:
                val = parts[-1].decode("utf-8", errors="replace") if parts else ""
                cat, risk = classify_metadata_tag(key, "PNG-iTXt")
                items.append(MetadataItem("PNG-iTXt", key, truncate_value(val), cat, risk))
        elif chunk_type == "tIME" and len(chunk_data) == 7:
            year, month, day, hour, minute, second = struct.unpack(">HBBBBB", chunk_data)
            ts = f"{year:04d}-{month:02d}-{day:02d} {hour:02d}:{minute:02d}:{second:02d} UTC"
            items.append(MetadataItem("PNG-tIME", "LastModifiedTime", ts, "timestamp", "medium"))
        elif chunk_type == "eXIf":
            items.append(
                MetadataItem("PNG-eXIf", "EmbeddedEXIFChunk", f"<{len(chunk_data)} bytes>", "device", "high")
            )
        elif chunk_type == "iCCP":
            prof_name = chunk_data.split(b"\x00", 1)[0].decode("latin1", errors="replace")
            items.append(
                MetadataItem(
                    "PNG-iCCP",
                    "ICCProfile",
                    prof_name or f"<{len(chunk_data)} bytes>",
                    "color_profile",
                    "low",
                )
            )
        elif chunk_type == "IEND":
            break

    return items


def _scan_webp_chunks(data: bytes) -> tuple[list[MetadataItem], bool]:
    """Scan WebP RIFF chunks for XMP, ICCP, and detect VP8L lossless encoding."""
    items: list[MetadataItem] = []
    is_lossless = False
    if len(data) < 12 or data[:4] != b"RIFF" or data[8:12] != b"WEBP":
        return items, is_lossless

    pos = 12
    n = len(data)
    while pos + 8 <= n:
        fourcc = data[pos : pos + 4].decode("latin1", errors="replace")
        chunk_size = struct.unpack("<I", data[pos + 4 : pos + 8])[0]
        chunk_start = pos + 8
        chunk_end = chunk_start + chunk_size
        if chunk_end > n:
            break
        chunk_data = data[chunk_start:chunk_end]
        pos = chunk_end + (chunk_size % 2)

        if fourcc == "VP8L":
            is_lossless = True
        elif fourcc == "XMP ":
            items.extend(parse_xmp_items(chunk_data, source_label="WebP-XMP"))
        elif fourcc == "ICCP":
            items.append(
                MetadataItem("WebP-ICCP", "ICCProfile", f"<{len(chunk_data)} bytes>", "color_profile", "low")
            )

    return items, is_lossless


def _extract_pillow_exif(img: Image.Image) -> list[MetadataItem]:
    """Extract top-level EXIF, ExifIFD, GPSInfo, and IFD1 thumbnail metadata."""
    items: list[MetadataItem] = []
    try:
        exif = img.getexif()
    except Exception:
        return items

    if not exif:
        return items

    for tag_id, value in exif.items():
        if tag_id in (0x8769, 0x8825, 0xA005):
            continue
        tag_name = str(ExifTags.TAGS.get(tag_id, f"Tag_0x{tag_id:04X}"))
        cat, risk = classify_metadata_tag(tag_name, "EXIF")
        items.append(MetadataItem("EXIF", tag_name, truncate_value(value), cat, risk))

    for ifd_enum, label in _IFD_NAMES.items():
        try:
            sub_ifd = exif.get_ifd(ifd_enum)
        except Exception:
            sub_ifd = None
        if not sub_ifd:
            continue

        if ifd_enum == ExifTags.IFD.GPSInfo:
            lat = _format_gps_dms(sub_ifd.get(2), sub_ifd.get(1))
            lon = _format_gps_dms(sub_ifd.get(4), sub_ifd.get(3))
            if lat:
                items.append(MetadataItem("GPS", "GPSLatitude", lat, "location", "high"))
            if lon:
                items.append(MetadataItem("GPS", "GPSLongitude", lon, "location", "high"))
            for gps_id, gps_val in sub_ifd.items():
                if (lat and gps_id in (1, 2)) or (lon and gps_id in (3, 4)):
                    continue
                gps_name = str(ExifTags.GPSTAGS.get(gps_id, f"GPSTag_0x{gps_id:04X}"))
                items.append(
                    MetadataItem("GPS", gps_name, truncate_value(gps_val), "location", "high")
                )
        elif ifd_enum == ExifTags.IFD.IFD1:
            items.append(
                MetadataItem(
                    "EXIF-Thumbnail",
                    "EmbeddedThumbnail",
                    f"Embedded preview IFD ({len(sub_ifd)} tags)",
                    "device",
                    "high",
                )
            )
        else:
            for sub_id, sub_val in sub_ifd.items():
                sub_name = str(ExifTags.TAGS.get(sub_id, f"Tag_0x{sub_id:04X}"))
                cat, risk = classify_metadata_tag(sub_name, label)
                items.append(MetadataItem(label, sub_name, truncate_value(sub_val), cat, risk))

    return items


def inspect_image(data: bytes, file_type: str) -> InspectionResult:
    """Inspect an image file strictly in memory (io.BytesIO) and return all discovered metadata."""
    items: list[MetadataItem] = []

    with Image.open(io.BytesIO(data)) as img:
        summary = {
            "width": img.width,
            "height": img.height,
            "mode": img.mode,
            "format": file_type.upper(),
            "animated": bool(getattr(img, "is_animated", False)),
            "frames": int(getattr(img, "n_frames", 1)),
        }
        items.extend(_extract_pillow_exif(img))

        if file_type == "jpeg" and "icc_profile" in img.info:
            icc_bytes = img.info["icc_profile"]
            items.append(
                MetadataItem(
                    "JPEG-APP2",
                    "ICCProfile",
                    f"<{len(icc_bytes)} bytes>",
                    "color_profile",
                    "low",
                )
            )

    if file_type == "jpeg":
        items.extend(_scan_jpeg_segments(data))
    elif file_type == "png":
        items.extend(_scan_png_chunks(data))
    elif file_type == "webp":
        webp_items, _ = _scan_webp_chunks(data)
        items.extend(webp_items)

    return InspectionResult(
        file_type=file_type,
        mime_type=MIME_BY_TYPE[file_type],
        original_size=len(data),
        summary=summary,
        items=items,
    )


def strip_image(
    data: bytes,
    file_type: str,
    clean_filename: str,
    options: CleanOptions | None = None,
) -> CleanResult:
    """Strip all tracking metadata from an image in memory (io.BytesIO) and re-verify."""
    opts = options or CleanOptions()
    before = inspect_image(data, file_type)
    out_buf = io.BytesIO()

    webp_lossless = False
    if file_type == "webp":
        _, webp_lossless = _scan_webp_chunks(data)

    with Image.open(io.BytesIO(data)) as img:
        is_animated = bool(getattr(img, "is_animated", False)) and getattr(img, "n_frames", 1) > 1
        icc_profile = None if opts.strip_icc else img.info.get("icc_profile")

        if is_animated and file_type in ("png", "webp"):
            frames: list[Image.Image] = []
            durations: list[int] = []
            for idx in range(getattr(img, "n_frames", 1)):
                img.seek(idx)
                durations.append(int(img.info.get("duration", 100)))
                frame = img.copy()
                frame.info.clear()
                frames.append(frame)

            save_kwargs: dict[str, Any] = {
                "save_all": True,
                "append_images": frames[1:],
                "duration": durations,
                "loop": int(img.info.get("loop", 0)),
            }
            if icc_profile:
                save_kwargs["icc_profile"] = icc_profile
            if file_type == "png":
                save_kwargs["pnginfo"] = PngImagePlugin.PngInfo()
                frames[0].save(out_buf, format="PNG", **save_kwargs)
            else:
                if webp_lossless:
                    save_kwargs["lossless"] = True
                else:
                    save_kwargs["quality"] = opts.jpeg_quality
                frames[0].save(out_buf, format="WEBP", **save_kwargs)
        else:
            # Bake EXIF orientation into pixel geometry before dropping EXIF
            clean_img = ImageOps.exif_transpose(img)
            if clean_img is img:
                clean_img = img.copy()
            clean_img.info.clear()
            if icc_profile:
                clean_img.info["icc_profile"] = icc_profile

            if file_type == "jpeg":
                if clean_img.mode not in ("RGB", "L", "CMYK"):
                    clean_img = clean_img.convert("RGB")
                save_kwargs = {
                    "format": "JPEG",
                    "quality": opts.jpeg_quality,
                    "optimize": True,
                }
                if clean_img.mode == "RGB":
                    save_kwargs["subsampling"] = 0
                if icc_profile:
                    save_kwargs["icc_profile"] = icc_profile
                clean_img.save(out_buf, **save_kwargs)
            elif file_type == "png":
                save_kwargs = {
                    "format": "PNG",
                    "pnginfo": PngImagePlugin.PngInfo(),
                    "optimize": True,
                }
                if icc_profile:
                    save_kwargs["icc_profile"] = icc_profile
                clean_img.save(out_buf, **save_kwargs)
            elif file_type == "webp":
                save_kwargs = {"format": "WEBP"}
                if webp_lossless:
                    save_kwargs["lossless"] = True
                else:
                    save_kwargs["quality"] = opts.jpeg_quality
                    save_kwargs["method"] = 4
                if icc_profile:
                    save_kwargs["icc_profile"] = icc_profile
                clean_img.save(out_buf, **save_kwargs)

    cleaned_bytes = out_buf.getvalue()
    after = inspect_image(cleaned_bytes, file_type)
    remaining_non_icc = [item for item in after.items if item.category != "color_profile"]
    verified_clean = len(remaining_non_icc) == 0 and (
        not opts.strip_icc or after.metadata_count == 0
    )

    return CleanResult(
        cleaned_bytes=cleaned_bytes,
        clean_filename=clean_filename,
        mime_type=MIME_BY_TYPE[file_type],
        original_size=len(data),
        cleaned_size=len(cleaned_bytes),
        before=before,
        after=after,
        verified_clean=verified_clean,
    )
