# ZeroTrace

**ZeroTrace** is an offline-first, zero-logging local privacy tool that inspects and strips hidden tracking metadata from images (`.jpg`, `.jpeg`, `.png`, `.webp`) and `.pdf` documents before sharing online.

---

## Why Metadata Matters for Journalists, Activists & Everyday Privacy

Files exported from smartphones, cameras, scanners, and document editors routinely embed invisible forensic fingerprints without warning:

- **EXIF GPS Coordinates**: Smartphones record exact latitude, longitude, and altitude where a photo was taken—capable of revealing safe houses, sources, protest staging areas, or home addresses.
- **Device & Lens Serial Numbers**: Cameras and phones often embed `BodySerialNumber`, `LensSerialNumber`, `Make`, `Model`, `HostComputer`, and proprietary `MakerNote` blocks that can correlate multiple anonymous uploads back to a single physical device.
- **Embedded Thumbnails (IFD1)**: Original uncropped previews can remain hidden inside JPEG EXIF thumbnails even after an image has been cropped or redacted.
- **Timestamps & Timezone Offsets**: `DateTimeOriginal`, `CreateDate`, `OffsetTime`, and PNG `tIME` chunks expose exact capture times and local timezone offsets.
- **PDF Author, Creator & XMP Streams**: Word processors and PDF tools embed system usernames (`/Author`), internal host software (`/Creator`, `/Producer`), private app state (`/PieceInfo`), reviewer identities (`/Annots`), and unique document UUIDs (`xmpMM:DocumentID`).

---

## Privacy & Security Architecture

- **100% In-Memory RAM Processing (`io.BytesIO`)**: Uploaded files are read directly into RAM, sanitized in memory, and streamed back to the browser. User files, filenames, and IP addresses are **never** written to disk or temporary folders.
- **Zero Request Logging**: `SilentRequestHandler` and disabled Flask/Werkzeug loggers suppress HTTP access logs, error traces, client IPs, and filenames.
- **Strict Offline Loopback**: Bound to `127.0.0.1:5001` with a strict `Content-Security-Policy` (`default-src 'self'`)—zero CDNs, zero external fonts, and zero outbound network requests.
- **Magic-Byte Verification**: Validates true binary file headers (`JPEG`, `PNG`, `WebP`, `PDF`) rather than trusting file extensions.
- **Before vs. After Verification**: Every cleaned file is re-inspected immediately after sanitization so you can verify all hidden tracking tags were eliminated before downloading.

---

## Project Structure

```text
ZeroTrace/
├── app.py                     # Flask entry point with SilentRequestHandler (zero HTTP logs)
├── config.py                  # Allowed file extensions, max upload size, and privacy settings
├── requirements.txt           # Flask, Pillow, pypdf
├── README.md                  # Documentation explaining metadata risks and setup
├── core/
│   ├── __init__.py            # Validation, tag classification, and unified inspect/strip dispatchers
│   ├── image_cleaner.py       # Inspects and strips EXIF/GPS/XMP/PNG/WebP metadata in memory
│   └── pdf_cleaner.py         # Inspects and strips Author/Creator/Producer/XMP metadata from PDFs in memory
├── templates/
│   └── index.html             # Drag-and-drop privacy dashboard UI
└── static/
    ├── css/
    │   └── style.css          # Dark-mode responsive UI styling
    └── js/
        └── app.js             # Before/After metadata comparison table & instant clean file download
```

---

## Setup & Usage

```powershell
# 1. Create and activate a virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install dependencies
pip install -r requirements.txt

# 3. Start ZeroTrace locally on http://127.0.0.1:5001
python app.py
```

Open `http://127.0.0.1:5001` in your browser, drop an image or PDF, review the **Before vs. After** metadata comparison table, and download the sanitized copy.
