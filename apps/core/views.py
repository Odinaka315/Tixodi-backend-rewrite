from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status


class UploadSignatureView(APIView):
    throttle_scope = "uploads"

    def post(self, request):
        # Signature generation will go here.
        return Response(
            {"detail": "Upload signature endpoint is working."},
            status=status.HTTP_200_OK,
        )