import time

import cloudinary.utils
from django.conf import settings
from rest_framework.exceptions import ValidationError
from rest_framework.response import Response
from rest_framework.views import APIView

FOLDERS = {"avatar": "avatars", "venue": "venues", "event": "events"}


class UploadSignatureView(APIView):
    throttle_scope = "uploads"

    def post(self, request):
        purpose = request.data.get("purpose")
        if purpose not in FOLDERS:
            raise ValidationError({"purpose": [f"Must be one of: {', '.join(FOLDERS)}"]})

        params = {
            "timestamp": int(time.time()),
            "folder": f"ticketing_app/{FOLDERS[purpose]}",
        }
        if purpose == "avatar":
            # Same public_id every time, so a new upload replaces the old image.
            params.update({"public_id": f"user_{request.user.id}_avatar", "overwrite": "true"})

        signature = cloudinary.utils.api_sign_request(params, settings.CLOUDINARY_API_SECRET)
        return Response({
            **params,
            "signature": signature,
            "api_key": settings.CLOUDINARY_API_KEY,
            "cloud_name": settings.CLOUDINARY_CLOUD_NAME,
        })