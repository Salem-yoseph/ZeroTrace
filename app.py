"""ZeroTrace Flask entry point with SilentRequestHandler (zero HTTP logs) on 127.0.0.1:5001."""

from __future__ import annotations

import io
import json
import logging
import zipfile
from typing import Any

from flask import Flask, Response, jsonify, render_template, request
from werkzeug.exceptions import HTTPException, RequestEntityTooLarge
from werkzeug.serving import WSGIRequestHandler

from config import (
    APP_NAME,
    APP_VERSION,
    HOST,
    MAX_BATCH_FILES,
    MAX_FILE_SIZE_BYTES,
    MAX_REQUEST_BYTES,
    PORT,
    SECURITY_HEADERS,
)
from core import CleanOptions, ValidationError, inspect_file, sanitize_download_filename, strip_file


class SilentRequestHandler(WSGIRequestHandler):
    """WSGI request handler that suppresses all HTTP access logs, client IPs, and error logs."""

    def log(self, type: str, message: str, *args: Any) -> None:  # noqa: A002
        return

    def log_request(self, code: int | str = "-", size: int | str = "-") -> None:
        return

    def log_error(self, format: str, *args: Any) -> None:  # noqa: A002
        return


def _silence_loggers(app: Flask) -> None:
    """Disable Flask and Werkzeug loggers so filenames, metadata, and IPs are never logged."""
    for logger_name in ("werkzeug", "flask.app", app.logger.name):
        logger = logging.getLogger(logger_name)
        logger.handlers.clear()
        logger.addHandler(logging.NullHandler())
        logger.propagate = False
        logger.disabled = True
        logger.setLevel(logging.CRITICAL + 10)

    app.logger.handlers.clear()
    app.logger.addHandler(logging.NullHandler())
    app.logger.propagate = False
    app.logger.disabled = True


def _parse_bool(val: str | None, default: bool = False) -> bool:
    if val is None:
        return default
    return val.strip().lower() in {"1", "true", "yes", "on"}


def _parse_options() -> CleanOptions:
    strip_icc = _parse_bool(request.form.get("strip_icc"), default=False)
    strip_pdf_annotations = _parse_bool(
        request.form.get("strip_pdf_annotations"), default=False
    )
    raw_quality = request.form.get("jpeg_quality")
    jpeg_quality = 95
    if raw_quality is not None:
        try:
            jpeg_quality = max(70, min(100, int(raw_quality)))
        except ValueError:
            jpeg_quality = 95

    return CleanOptions(
        strip_icc=strip_icc,
        strip_pdf_annotations=strip_pdf_annotations,
        jpeg_quality=jpeg_quality,
    )


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    """Create and configure the offline-first, zero-logging ZeroTrace Flask app."""
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config.update(
        MAX_CONTENT_LENGTH=MAX_REQUEST_BYTES,
        MAX_FORM_MEMORY_SIZE=MAX_FILE_SIZE_BYTES,
        JSON_SORT_KEYS=False,
        SEND_FILE_MAX_AGE_DEFAULT=0,
    )
    if test_config:
        app.config.update(test_config)

    _silence_loggers(app)

    @app.after_request
    def apply_security_headers(response: Response) -> Response:
        for header, value in SECURITY_HEADERS.items():
            response.headers[header] = value
        return response

    @app.get("/")
    def index() -> str:
        return render_template("index.html", app_name=APP_NAME, app_version=APP_VERSION)

    @app.get("/api/health")
    def health() -> Response:
        return jsonify(
            {
                "status": "ok",
                "app": APP_NAME,
                "version": APP_VERSION,
                "offline": True,
                "logging": False,
                "in_memory_only": True,
            }
        )

    @app.post("/api/inspect")
    def api_inspect() -> tuple[Response, int] | Response:
        uploaded = request.files.get("file")
        if uploaded is None:
            return jsonify({"error": "No file provided in 'file' field."}), 400

        data = uploaded.read()
        try:
            file_type, inspection = inspect_file(data, uploaded.filename)
        except ValidationError as exc:
            return jsonify({"error": str(exc)}), 400

        clean_name = sanitize_download_filename(uploaded.filename, file_type)
        return jsonify({"clean_filename": clean_name, "inspection": inspection.to_dict()})

    @app.post("/api/strip")
    def api_strip() -> tuple[Response, int] | Response:
        uploaded = request.files.get("file")
        if uploaded is None:
            return jsonify({"error": "No file provided in 'file' field."}), 400

        data = uploaded.read()
        options = _parse_options()

        try:
            result = strip_file(data, uploaded.filename, options)
        except ValidationError as exc:
            return jsonify({"error": str(exc)}), 400

        summary_payload = {
            "clean_filename": result.clean_filename,
            "mime_type": result.mime_type,
            "original_size": result.original_size,
            "cleaned_size": result.cleaned_size,
            "bytes_removed": result.bytes_removed,
            "verified_clean": result.verified_clean,
            "before_count": result.before.metadata_count,
            "after_count": result.after.metadata_count,
            "after_items": [item.to_dict() for item in result.after.items[:25]],
        }

        response = Response(result.cleaned_bytes, mimetype=result.mime_type)
        response.headers["Content-Disposition"] = (
            f'attachment; filename="{result.clean_filename}"'
        )
        response.headers["X-ZeroTrace-Report"] = json.dumps(
            summary_payload, separators=(",", ":")
        )
        response.headers["Access-Control-Expose-Headers"] = (
            "X-ZeroTrace-Report, Content-Disposition"
        )
        return response

    @app.post("/api/strip-batch")
    def api_strip_batch() -> tuple[Response, int] | Response:
        files = request.files.getlist("files")
        if not files:
            return jsonify({"error": "No files provided in 'files' field."}), 400

        if len(files) > MAX_BATCH_FILES:
            return (
                jsonify({"error": f"Batch limit is {MAX_BATCH_FILES} files per request."}),
                400,
            )

        options = _parse_options()
        zip_buf = io.BytesIO()
        used_names: dict[str, int] = {}
        batch_reports: list[dict[str, Any]] = []

        with zipfile.ZipFile(zip_buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
            for uploaded in files:
                data = uploaded.read()
                try:
                    result = strip_file(data, uploaded.filename, options)
                except ValidationError as exc:
                    return jsonify({"error": str(exc)}), 400

                arcname = result.clean_filename
                if arcname in used_names:
                    used_names[arcname] += 1
                    dot_idx = arcname.rfind(".")
                    if dot_idx != -1:
                        arcname = (
                            f"{arcname[:dot_idx]}_{used_names[arcname]}{arcname[dot_idx:]}"
                        )
                    else:
                        arcname = f"{arcname}_{used_names[arcname]}"
                else:
                    used_names[arcname] = 1

                # Neutral timestamp avoids leaking local clock inside ZIP entries
                info = zipfile.ZipInfo(filename=arcname, date_time=(1980, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                zf.writestr(info, result.cleaned_bytes)

                batch_reports.append(
                    {
                        "clean_filename": arcname,
                        "original_size": result.original_size,
                        "cleaned_size": result.cleaned_size,
                        "before_count": result.before.metadata_count,
                        "after_count": result.after.metadata_count,
                        "verified_clean": result.verified_clean,
                    }
                )

        response = Response(zip_buf.getvalue(), mimetype="application/zip")
        response.headers["Content-Disposition"] = (
            'attachment; filename="zerotrace_clean_bundle.zip"'
        )
        response.headers["X-ZeroTrace-Batch-Summary"] = json.dumps(
            {
                "count": len(batch_reports),
                "all_verified_clean": all(r["verified_clean"] for r in batch_reports),
                "files": batch_reports,
            },
            separators=(",", ":"),
        )
        response.headers["Access-Control-Expose-Headers"] = (
            "X-ZeroTrace-Batch-Summary, Content-Disposition"
        )
        return response

    @app.errorhandler(RequestEntityTooLarge)
    def handle_too_large(_err: RequestEntityTooLarge) -> tuple[Response, int]:
        return (
            jsonify(
                {
                    "error": (
                        f"Request exceeds limit. Maximum single file size is "
                        f"{MAX_FILE_SIZE_BYTES // (1024 * 1024)} MB."
                    )
                }
            ),
            413,
        )

    @app.errorhandler(HTTPException)
    def handle_http_error(err: HTTPException) -> tuple[Response, int]:
        return jsonify({"error": err.description or "Request error."}), err.code or 400

    @app.errorhandler(Exception)
    def handle_unexpected_error(_err: Exception) -> tuple[Response, int]:
        return jsonify({"error": "Internal processing error."}), 500

    return app


def main() -> None:
    app = create_app()
    print(f"{APP_NAME} v{APP_VERSION} listening locally on http://{HOST}:{PORT}")
    print("Mode: Offline-first | Strictly in-memory RAM | Zero HTTP logging")
    app.run(
        host=HOST,
        port=PORT,
        debug=False,
        use_reloader=False,
        threaded=True,
        request_handler=SilentRequestHandler,
    )


if __name__ == "__main__":
    main()
