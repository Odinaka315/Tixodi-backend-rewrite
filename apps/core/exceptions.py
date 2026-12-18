from rest_framework.exceptions import ValidationError
from rest_framework.views import exception_handler


def api_exception_handler(exc, context):
    response = exception_handler(exc, context)
    if response is None:
        return None  # unhandled -> Django's 500

    if isinstance(exc, ValidationError):
        response.data = {
            "detail": "Validation failed.",
            "code": "validation_error",
            "errors": response.data,
        }
    else:
        message = response.data.get("detail") if isinstance(response.data, dict) else None
        response.data = {
            "detail": str(message) if message else "Request failed.",
            "code": getattr(getattr(exc, "detail", None), "code", None) or "error",
        }
    return response