
from django.contrib.auth import get_user_model
from django.db import transaction
from django.core.exceptions import ValidationError as DjangoValidationError
from django.conf import settings
from rest_framework import status
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView
from .cookies import set_refresh_cookie, clear_refresh_cookie
from django.contrib.auth.models import update_last_login
from rest_framework_simplejwt.serializers import TokenRefreshSerializer
from rest_framework_simplejwt.tokens import RefreshToken
from rest_framework_simplejwt.exceptions import TokenError, InvalidToken
from .security import enforce_trusted_origin
from rest_framework.exceptions import ValidationError
from .utils import is_trusted_origin
from .serializers import (
    RegisterSerializer,
    VerifyEmailSerializer,
    LoginSerializer,
    ForgotPasswordSerializer,
    ResetPasswordSerializer,
    ChangePasswordSerializer,
    GoogleLoginSerializer,
    UserSerializer
)

from .services import issue_tokens, request_password_reset, google_login
from .tasks import send_welcome_email
from .tokens import (
    read_token, 
    EMAIL_VERIFY_SALT, 
    EMAIL_VERIFY_MAX_AGE, 
    PASSWORD_RESET_SALT, 
    PASSWORD_RESET_MAX_AGE
)
from .cookies import set_refresh_cookie, clear_refresh_cookie
from .utils import is_trusted_origin

User = get_user_model()


class RegisterView(APIView):
    permission_classes = [AllowAny]
    throttle_scope = "auth"

    def post(self, request):
        serializer = RegisterSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        return Response(
            {"detail": "Check your email to verify your account."},
            status=status.HTTP_201_CREATED,
        )


class LoginView(APIView):
    permission_classes = [AllowAny]
    throttle_scope = "auth"

    def post(self, request):
        serializer = LoginSerializer(
            data=request.data,
            context={"request": request},
        )
        serializer.is_valid(raise_exception=True)

        user = serializer.validated_data["user"]

        # Update last_login after successful authentication.
        update_last_login(None, user)

        tokens = issue_tokens(user)

        response = Response(
            {"access": tokens["access"]},
            status=status.HTTP_200_OK,
        )

        set_refresh_cookie(response, tokens["refresh"])

        return response




class RefreshView(APIView):
    permission_classes = [AllowAny]
    throttle_scope = "refresh"
    def post(self, request):
        enforce_trusted_origin(request)
        raw_refresh = request.COOKIES.get(settings.REFRESH_COOKIE_NAME)

        if not raw_refresh:
            return Response(
                {"detail": "Refresh token is missing."},
                status=status.HTTP_401_UNAUTHORIZED,
            )

        # Step 1: Validate the refresh token.
        try:
            refresh_token = RefreshToken(raw_refresh)
        except TokenError:
            response = Response(
                {"detail": "Invalid or expired refresh token."},
                status=status.HTTP_401_UNAUTHORIZED,
            )
            clear_refresh_cookie(response)
            return response

        # Step 2: Retrieve the user associated with the token.
        user_id = refresh_token["user_id"]

        try:
            user = User.objects.get(pk=user_id)
        except (User.DoesNotExist, DjangoValidationError, ValueError):
            user = None

        # Step 3: Check the current account state.
        if (
            user is None
            or not user.is_active
            or not user.is_verified
            or refresh_token.get("tv") != user.token_version
        ):
            response = Response(
                {"detail": "Account is unavailable. Please log in again."},
                status=status.HTTP_401_UNAUTHORIZED,
            )
            clear_refresh_cookie(response)
            return response

        # Step 4: Only refresh tokens belonging to valid accounts.
        serializer = TokenRefreshSerializer(
            data={"refresh": raw_refresh}
        )

        try:
            serializer.is_valid(raise_exception=True)
        except TokenError:
            response = Response(
                {"detail": "Invalid or expired refresh token."},
                status=status.HTTP_401_UNAUTHORIZED,
            )
            clear_refresh_cookie(response)
            return response

        validated_data = serializer.validated_data

        response = Response(
            {"access": validated_data["access"]},
            status=status.HTTP_200_OK,
        )

        # Step 5: Replace the old refresh cookie after rotation.
        new_refresh = validated_data.get("refresh")

        if new_refresh:
            set_refresh_cookie(response, new_refresh)

        if not is_trusted_origin(request):
            return Response(
                {"detail": "Origin not allowed."},
                status=status.HTTP_403_FORBIDDEN,
            )

        return response



class LogoutView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        enforce_trusted_origin(request)

        raw_refresh = request.COOKIES.get(
            settings.REFRESH_COOKIE_NAME
        )

        if raw_refresh:
            try:
                RefreshToken(raw_refresh).blacklist()
            except TokenError:
                # Logout should succeed even if the token is invalid,
                # expired, or already blacklisted.
                pass

        if not is_trusted_origin(request):
            return Response(
                {"detail": "Origin not allowed."},
                status=status.HTTP_403_FORBIDDEN,
            )

        response = Response({"detail": "Successfully logged out."},status=status.HTTP_200_OK)

        clear_refresh_cookie(response)

        return response



class VerifyEmailView(APIView):
    permission_classes = [AllowAny]
    throttle_scope = "auth"

    def post(self, request):
        serializer = VerifyEmailSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        payload = read_token(
            serializer.validated_data["token"],
            EMAIL_VERIFY_SALT,
            EMAIL_VERIFY_MAX_AGE,
        )

        if payload is None:
            return Response(
                {"detail": "Invalid or expired verification token."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        uid = payload.get("uid")
        token_version = payload.get("v")

        # Validate token payload.
        if uid is None or token_version is None:
            return Response(
                {"detail": "Malformed verification token payload."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        # Retrieve the user.
        try:
            user = User.objects.get(pk=uid)
        except (User.DoesNotExist, DjangoValidationError, ValueError):
            return Response(
                {"detail": "Invalid verification token."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        # Ensure the verification token is still valid.
        if token_version != user.token_version:
            return Response(
                {"detail": "Verification token is no longer valid."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        # Reject unavailable accounts.
        if not user.is_active:
            return Response(
                {"detail": "This account is not available."},
                status=status.HTTP_403_FORBIDDEN,
            )

        detail = "Email is already verified."

        # Verify the account if it hasn't already been verified.
        if user.is_verified:
            return Response(
                {"detail": "Email is already verified. Please log in."},
                status=status.HTTP_200_OK,
            )

        with transaction.atomic():
            updated = User.objects.filter(
                pk=user.pk, is_verified=False, token_version=token_version, is_active=True
            ).update(is_verified=True)
            if updated:
                transaction.on_commit(lambda: send_welcome_email.delay(str(user.id)))

        if not updated:  # a concurrent request won the race and gets the session
            return Response(
                {"detail": "Email is already verified. Please log in."},
                status=status.HTTP_200_OK,
            )

        user.is_verified = True
        tokens = issue_tokens(user)
        response = Response(
            {"detail": "Email verified successfully.", "access": tokens["access"]},
            status=status.HTTP_200_OK,
        )
        set_refresh_cookie(response, tokens["refresh"])
        return response



class UserMeView(APIView):

    def get(self, request):
        serializer = UserSerializer(request.user)

        return Response(
            serializer.data,
            status=status.HTTP_200_OK,
        )

    def patch(self, request):
        serializer = UserSerializer(
            instance=request.user,
            data=request.data,
            partial=True,
        )

        serializer.is_valid(raise_exception=True)
        serializer.save()

        return Response(
            serializer.data,
            status=status.HTTP_200_OK,
        )
class ForgotPasswordView(APIView):
    permission_classes = [AllowAny]
    throttle_scope = "auth"

    def post(self, request):
        serializer = ForgotPasswordSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        request_password_reset(
            serializer.validated_data["email"]
        )

        return Response(
            {
                "detail": (
                    "If an account exists with that email, "
                    "a password reset link will be sent."
                )
            },
            status=200,
        )

class ResetPasswordView(APIView):
    permission_classes = [AllowAny]
    throttle_scope = "auth"

    def post(self, request):
        serializer = ResetPasswordSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        token = serializer.validated_data["token"]
        new_password = serializer.validated_data["new_password"]

        payload = read_token(
            token,
            PASSWORD_RESET_SALT,
            PASSWORD_RESET_MAX_AGE,
        )

        if not payload:
            return Response(
                {"detail": "Invalid or expired password reset token."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        uid = payload.get("uid")
        token_version = payload.get("v")

        if uid is None or token_version is None:
            return Response(
                {"detail": "Invalid password reset token."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        try:
            with transaction.atomic():
                user = User.objects.select_for_update().get(pk=uid)

                if not user.is_active or not user.is_verified:
                    return Response(
                        {"detail": "This account is not available."},
                        status=status.HTTP_400_BAD_REQUEST,
                    )

                if token_version != user.token_version:
                    return Response(
                        {
                            "detail": (
                                "This password reset link is no longer valid."
                            )
                        },
                        status=status.HTTP_400_BAD_REQUEST,
                    )

                user.set_password(new_password)
                user.token_version += 1
                user.save(update_fields=["password", "token_version"])

        except (
            User.DoesNotExist,
            DjangoValidationError,
            ValueError,
            TypeError,
        ):
            return Response(
                {"detail": "Invalid password reset token."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        return Response(
            {"detail": "Your password has been reset successfully."},
            status=status.HTTP_200_OK,
        )
    
class ChangePasswordView(APIView):
    throttle_scope = "auth"

    def patch(self, request):
        serializer = ChangePasswordSerializer(
            data=request.data,
            context={"request": request},
        )

        serializer.is_valid(raise_exception=True)

        with transaction.atomic():
            # Lock and re-fetch the user from the database.
            user = User.objects.select_for_update().get(
                pk=request.user.pk
            )

            old_password = serializer.validated_data["old_password"]
            new_password = serializer.validated_data["new_password"]

            # Recheck the old password against the locked database row.
            if not user.check_password(old_password):
                raise ValidationError({
                    "old_password": [
                        "Your current password is incorrect."
                    ]
                })

            # Prevent changing to the same password.
            if old_password == new_password:
                raise ValidationError({
                    "new_password": [
                        "Your new password must differ from your current password."
                    ]
                })

            user.set_password(new_password)
            user.token_version += 1

            user.save(
                update_fields=["password", "token_version"]
            )

        # Issue tokens using the updated token_version.
        tokens = issue_tokens(user)

        response = Response(
            {
                "detail": "Password changed successfully.",
                "access": tokens["access"],
            },
            status=status.HTTP_200_OK,
        )

        set_refresh_cookie(response, tokens["refresh"])

        return response


class GoogleLoginView(APIView):
    permission_classes = [AllowAny]
    throttle_scope = "auth"

    def post(self, request):
        serializer = GoogleLoginSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        credential = serializer.validated_data["credential"]

        try:
            user = google_login(credential)
        except ValueError:
            return Response(
                {"detail": "Unable to authenticate with Google."},
                status=status.HTTP_401_UNAUTHORIZED,
            )

        update_last_login(None, user)

        tokens = issue_tokens(user)

        response = Response(
            {"access": tokens["access"]},
            status=status.HTTP_200_OK,
        )

        set_refresh_cookie(response, tokens["refresh"])

        return response