"""ZeroTrace configuration: allowed formats, upload limits, and offline privacy settings."""

from __future__ import annotations

APP_NAME = "ZeroTrace"
APP_VERSION = "1.0.0"

# Bind strictly to local loopback interface
HOST = "127.0.0.1"
PORT = 5001

# In-memory upload limits
MAX_FILE_SIZE_BYTES = 50 * 1024 * 1024  # 50 MiB per file
MAX_BATCH_FILES = 25
MAX_REQUEST_BYTES = 150 * 1024 * 1024  # 150 MiB total request cap

# Allowed file extensions and MIME mappings
ALLOWED_EXTENSIONS = frozenset({".jpg", ".jpeg", ".png", ".webp", ".pdf"})

MIME_BY_TYPE = {
    "jpeg": "image/jpeg",
    "png": "image/png",
    "webp": "image/webp",
    "pdf": "application/pdf",
}

CANONICAL_EXT_BY_TYPE = {
    "jpeg": ".jpg",
    "png": ".png",
    "webp": ".webp",
    "pdf": ".pdf",
}

# Privacy & offline-first enforcement flags
ZERO_LOGGING = True
IN_MEMORY_ONLY = True
STRIP_ZIP_TIMESTAMPS = True

# Strict offline Content Security Policy & anti-caching headers
SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "img-src 'self' blob: data:; "
        "connect-src 'self'; "
        "font-src 'self'; "
        "object-src 'none'; "
        "base-uri 'none'; "
        "frame-ancestors 'none'; "
        "form-action 'self'"
    ),
    "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
    "Pragma": "no-cache",
    "Expires": "0",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=(), interest-cohort=()",
}
