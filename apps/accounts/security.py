from django.conf import settings
from rest_framework.exceptions import PermissionDenied


def enforce_trusted_origin(request):
    origin = request.headers.get("Origin")
    if origin is None:  # curl, tests, server-to-server; browsers always send Origin on POST
        return
    if origin not in settings.CORS_ALLOWED_ORIGINS:
        raise PermissionDenied("Untrusted origin.")