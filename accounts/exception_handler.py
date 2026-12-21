"""One error envelope for the whole API.

    {"error": {"code": "<machine_code>", "message": "<human text>",
               "fields": {...}}}          # "fields" only for validation errors
"""
import logging

from rest_framework.exceptions import ValidationError
from rest_framework.response import Response
from rest_framework.views import exception_handler as drf_exception_handler

from accounts.errors import ServiceError

logger = logging.getLogger(__name__)


def _envelope(code: str, message: str, fields=None) -> dict:
    error = {"code": code, "message": message}
    if fields is not None:
        error["fields"] = fields
    return {"error": error}


def api_exception_handler(exc, context):
    if isinstance(exc, ServiceError):
        response = Response(_envelope(exc.code, exc.message), status=exc.http_status)
        if exc.retry_after:
            response["Retry-After"] = str(exc.retry_after)
        return response

    response = drf_exception_handler(exc, context)
    if response is None:
        # Unexpected error: log details server-side, expose nothing.
        logger.error("Unhandled exception in API view", exc_info=exc)
        return Response(
            _envelope("server_error", "An unexpected error occurred."), status=500
        )

    data = response.data
    if isinstance(exc, ValidationError):
        response.data = _envelope(
            "validation_error", "The request data is invalid.", fields=data
        )
        return response

    detail = data.get("detail") if isinstance(data, dict) else None
    code = (
        (data.get("code") if isinstance(data, dict) else None)
        or getattr(detail, "code", None)
        or getattr(exc, "default_code", "error")
    )
    response.data = _envelope(str(code), str(detail or "Request failed."))
    return response
