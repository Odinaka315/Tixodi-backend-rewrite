from django.conf import settings


def is_trusted_origin(request):
    origin = request.headers.get("Origin")

    if not origin:
        return True

    return origin in settings.CORS_ALLOWED_ORIGINS