
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import override_settings

from rest_framework import status
from rest_framework.test import APITestCase
from django.conf import settings
from django.core import signing
from apps.accounts.tokens import EMAIL_VERIFY_SALT, PASSWORD_RESET_SALT, make_token


User = get_user_model()





# @override_settings(
#     REST_FRAMEWORK={
#         "DEFAULT_AUTHENTICATION_CLASSES": [
#             "rest_framework_simplejwt.authentication.JWTAuthentication",
#         ],
#         "DEFAULT_PERMISSION_CLASSES": [
#             "rest_framework.permissions.IsAuthenticated",
#         ],
#         "DEFAULT_THROTTLE_CLASSES": [
#             "rest_framework.throttling.ScopedRateThrottle",
#         ],
#         "DEFAULT_THROTTLE_RATES": {
#             "auth": "1000/min",
#         },
#     }
# )
class AuthenticationTests(APITestCase):
    FORGOT_PASSWORD_URL = "/api/v1/auth/forgot-password/"
    RESET_PASSWORD_URL = "/api/v1/auth/reset-password/"
    CHANGE_PASSWORD_URL = "/api/v1/auth/me/change-password/"
    LOGOUT_URL = "/api/v1/auth/logout/"
    REFRESH_URL = "/api/v1/auth/refresh/"
    VERIFY_EMAIL_URL = "/api/v1/auth/verify-email/"


    def make_password_reset_token(self, user):
        return signing.dumps(
            {
                "uid": str(user.id),
                "v": user.token_version,
            },
            salt=PASSWORD_RESET_SALT,
        )

    def setUp(self):
        cache.clear()

        self.email = "testuser@example.com"
        self.password = "StrongPassword123!"

        self.user = User.objects.create_user(
            email=self.email,
            password=self.password,
            is_verified=True,
        )

        self.login_url = "/api/v1/auth/login/"
        self.refresh_url = "/api/v1/auth/refresh/"
        self.logout_url = "/api/v1/auth/logout/"
        self.me_url = "/api/v1/users/me/"
        self.verify_url = "/api/v1/auth/verify-email/"

        self.cookie_name = "refresh_token"

    def login(self):
        """Helper method to log in and return the response."""
        return self.client.post(
            self.login_url,
            {
                "email": self.email,
                "password": self.password,
            },
            format="json",
        )

    def get_refresh_cookie(self, response):
        """Extract refresh token from response cookie."""
        return response.cookies[self.cookie_name].value

    # --------------------------------------------------
    # 1. VALID LOGIN
    # --------------------------------------------------

    def test_valid_login_returns_access_and_refresh_cookie(self):
        response = self.login()

        self.assertEqual(response.status_code, status.HTTP_200_OK)

        self.assertIn("access", response.data)
        self.assertTrue(response.data["access"])

        self.assertIn(self.cookie_name, response.cookies)

        cookie = response.cookies[self.cookie_name]

        self.assertTrue(cookie["httponly"])
        self.assertTrue(cookie.value)

    # --------------------------------------------------
    # 2. WRONG PASSWORD AND UNKNOWN EMAIL
    # --------------------------------------------------

    def test_wrong_password_returns_401(self):
        response = self.client.post(
            self.login_url,
            {
                "email": self.email,
                "password": "WrongPassword123!",
            },
            format="json",
        )

        self.assertEqual(
            response.status_code,
            status.HTTP_401_UNAUTHORIZED,
        )

        self.assertEqual(
            response.data["detail"],
            "Invalid email or password",
        )

    def test_unknown_email_returns_same_401_message(self):
        response = self.client.post(
            self.login_url,
            {
                "email": "unknown@example.com",
                "password": "WrongPassword123!",
            },
            format="json",
        )

        self.assertEqual(
            response.status_code,
            status.HTTP_401_UNAUTHORIZED,
        )

        self.assertEqual(
            response.data["detail"],
            "Invalid email or password",
        )

    def test_wrong_password_and_unknown_email_have_identical_messages(self):
        wrong_password_response = self.client.post(
            self.login_url,
            {
                "email": self.email,
                "password": "WrongPassword123!",
            },
            format="json",
        )

        unknown_email_response = self.client.post(
            self.login_url,
            {
                "email": "unknown@example.com",
                "password": "WrongPassword123!",
            },
            format="json",
        )

        self.assertEqual(
            wrong_password_response.status_code,
            unknown_email_response.status_code,
        )

        self.assertEqual(
            wrong_password_response.data["detail"],
            unknown_email_response.data["detail"],
        )

    # --------------------------------------------------
    # 3. UNVERIFIED USER
    # --------------------------------------------------

    def test_unverified_user_cannot_login(self):
        self.user.is_verified = False
        self.user.save(update_fields=["is_verified"])

        response = self.client.post(
            self.login_url,
            {
                "email": self.email,
                "password": self.password,
            },
            format="json",
        )

        self.assertEqual(
            response.status_code,
            status.HTTP_403_FORBIDDEN,
        )

        self.assertEqual(
            response.data["detail"],
            "Please verify your email address to access this account.",
        )

    # --------------------------------------------------
    # 4. ACCESS TOKEN AUTHENTICATION
    # --------------------------------------------------

    def test_access_token_authenticates_protected_endpoint(self):
        login_response = self.login()

        access_token = login_response.data["access"]

        self.client.credentials(
            HTTP_AUTHORIZATION=f"Bearer {access_token}"
        )

        response = self.client.get(self.me_url)

        self.assertEqual(
            response.status_code,
            status.HTTP_200_OK,
        )

        self.assertEqual(
            response.data["email"],
            self.email,
        )

    # --------------------------------------------------
    # 5. REFRESH TOKEN ROTATION
    # --------------------------------------------------

    def test_refresh_returns_new_access_and_rotated_refresh_cookie(self):
        login_response = self.login()

        old_refresh = self.get_refresh_cookie(login_response)

        self.client.cookies[self.cookie_name] = old_refresh

        response = self.client.post(self.refresh_url)

        self.assertEqual(
            response.status_code,
            status.HTTP_200_OK,
        )

        self.assertIn("access", response.data)
        self.assertTrue(response.data["access"])

        self.assertIn(self.cookie_name, response.cookies)

        new_refresh = self.get_refresh_cookie(response)

        self.assertNotEqual(old_refresh, new_refresh)

    # --------------------------------------------------
    # 6. OLD REFRESH TOKEN REPLAY
    # --------------------------------------------------

    def test_old_refresh_token_is_rejected_after_rotation(self):
        login_response = self.login()

        old_refresh = self.get_refresh_cookie(login_response)

        self.client.cookies[self.cookie_name] = old_refresh

        refresh_response = self.client.post(self.refresh_url)

        self.assertEqual(
            refresh_response.status_code,
            status.HTTP_200_OK,
        )

        new_refresh = self.get_refresh_cookie(refresh_response)

        self.assertNotEqual(old_refresh, new_refresh)

        # Attempt to reuse the old refresh token.
        self.client.cookies[self.cookie_name] = old_refresh

        replay_response = self.client.post(self.refresh_url)

        self.assertEqual(
            replay_response.status_code,
            status.HTTP_401_UNAUTHORIZED,
        )

    # --------------------------------------------------
    # 7. LOGOUT INVALIDATES REFRESH TOKEN
    # --------------------------------------------------

    def test_logout_blacklists_refresh_token(self):
        login_response = self.login()

        old_refresh = self.get_refresh_cookie(login_response)

        self.client.cookies[self.cookie_name] = old_refresh

        logout_response = self.client.post(self.logout_url)

        self.assertEqual(
            logout_response.status_code,
            status.HTTP_200_OK,
        )

        # The response should clear the refresh cookie.
        self.assertIn(self.cookie_name, logout_response.cookies)

        self.assertEqual(
            logout_response.cookies[self.cookie_name].value,
            "",
        )

        # Restore the old cookie to simulate a stolen or replayed token.
        self.client.cookies[self.cookie_name] = old_refresh

        refresh_response = self.client.post(self.refresh_url)

        self.assertEqual(
            refresh_response.status_code,
            status.HTTP_401_UNAUTHORIZED,
        )

    # --------------------------------------------------
    # 8. EMAIL VERIFICATION AUTO-LOGIN
    # --------------------------------------------------

    @patch("apps.accounts.views.read_token")
    def test_email_verification_returns_access_and_refresh_cookie(
        self,
        mock_read_token,
    ):
        self.user.is_verified = False
        self.user.save(update_fields=["is_verified"])

        mock_read_token.return_value = {
            "uid": str(self.user.pk),
            "v": self.user.token_version,
        }

        response = self.client.post(
            self.verify_url,
            {"token": "test-verification-token"},
            format="json",
        )

        self.assertEqual(
            response.status_code,
            status.HTTP_200_OK,
        )

        self.assertEqual(
            response.data["detail"],
            "Email verified successfully.",
        )

        self.assertIn("access", response.data)
        self.assertTrue(response.data["access"])

        self.assertIn(self.cookie_name, response.cookies)

        cookie = response.cookies[self.cookie_name]

        self.assertTrue(cookie["httponly"])
        self.assertTrue(cookie.value)

        self.user.refresh_from_db()

        self.assertTrue(self.user.is_verified)

    @patch("apps.accounts.views.read_token")
    def test_already_verified_user_does_not_get_session_from_verify_link(
        self,
        mock_read_token,
    ):
        mock_read_token.return_value = {
            "uid": str(self.user.pk),
            "v": self.user.token_version,
        }

        response = self.client.post(
            self.verify_url,
            {"token": "test-verification-token"},
            format="json",
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(
            response.data["detail"],
            "Email is already verified. Please log in.",
        )

        # An already-used link must not log anyone in.
        self.assertNotIn("access", response.data)
        self.assertNotIn(self.cookie_name, response.cookies)


    def test_deactivated_user_cannot_refresh(self):
        login_response = self.login()
        old_refresh = self.get_refresh_cookie(login_response)

        self.user.is_active = False
        self.user.save(update_fields=["is_active"])

        self.client.cookies[self.cookie_name] = old_refresh

        response = self.client.post(self.refresh_url)

        self.assertEqual(
            response.status_code,
            status.HTTP_401_UNAUTHORIZED,
        )

        self.assertEqual(
            response.data["detail"],
            "Account is unavailable. Please log in again.",
        )

        self.assertEqual(
            response.cookies[self.cookie_name].value,
            "",
        )

    def test_unverified_user_cannot_refresh(self):
        login_response = self.login()
        old_refresh = self.get_refresh_cookie(login_response)

        self.user.is_verified = False
        self.user.save(update_fields=["is_verified"])

        self.client.cookies[self.cookie_name] = old_refresh

        response = self.client.post(self.refresh_url)

        self.assertEqual(
            response.status_code,
            status.HTTP_401_UNAUTHORIZED,
        )

        self.assertEqual(
            response.data["detail"],
            "Account is unavailable. Please log in again.",
        )

        self.assertEqual(
            response.cookies[self.cookie_name].value,
            "",
        )

    def test_deleted_user_cannot_refresh(self):
        login_response = self.login()
        old_refresh = self.get_refresh_cookie(login_response)

        self.user.delete()

        self.client.cookies[self.cookie_name] = old_refresh

        response = self.client.post(self.refresh_url)

        self.assertEqual(
            response.status_code,
            status.HTTP_401_UNAUTHORIZED,
        )

        self.assertEqual(
            response.data["detail"],
            "Account is unavailable. Please log in again.",
        )

        self.assertEqual(
            response.cookies[self.cookie_name].value,
            "",
        )

    def test_unverified_user_with_wrong_password_returns_401(self):
        self.user.is_verified = False
        self.user.save(update_fields=["is_verified"])

        response = self.client.post(
            self.login_url,
            {
                "email": self.email,
                "password": "WrongPassword123!",
            },
            format="json",
        )

        self.assertEqual(
            response.status_code,
            status.HTTP_401_UNAUTHORIZED,
        )

        self.assertEqual(
            response.data["detail"],
            "Invalid email or password",
        )

    def test_deactivated_account_cannot_re_register(self):
        self.user.is_active = False
        self.user.is_verified = False
        self.user.save(update_fields=["is_active", "is_verified"])

        response = self.client.post(
            "/api/v1/users/",
            {
                "email": self.email,
                "password": "AnotherStrongPassword123!",
                "first_name": "Test",
                "last_name": "User",
            },
            format="json",
        )

        self.assertEqual(
            response.status_code,
            status.HTTP_400_BAD_REQUEST,
        )

        self.user.refresh_from_db()

        self.assertFalse(self.user.is_active)
        self.assertFalse(self.user.check_password("AnotherStrongPassword123!"))



    def test_forgot_password_returns_same_response(self):
        known_response = self.client.post(
            self.FORGOT_PASSWORD_URL,
            {"email": self.user.email},
            format="json",
        )

        unknown_response = self.client.post(
            self.FORGOT_PASSWORD_URL,
            {"email": "unknown@example.com"},
            format="json",
        )

        self.assertEqual(known_response.status_code, status.HTTP_200_OK)
        self.assertEqual(unknown_response.status_code, status.HTTP_200_OK)

        self.assertEqual(known_response.data, unknown_response.data)

    def test_password_reset_token_is_single_use(self):
        token = self.make_password_reset_token(self.user)

        response = self.client.post(
            self.RESET_PASSWORD_URL,
            {
                "token": token,
                "new_password": "AnotherStrongPassword!2026",
            },
            format="json",
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)

        self.user.refresh_from_db()

        self.assertTrue(
            self.user.check_password("AnotherStrongPassword!2026")
        )

        # The same token must now fail.
        second_response = self.client.post(
            self.RESET_PASSWORD_URL,
            {
                "token": token,
                "new_password": "YetAnotherStrongPassword!2026",
            },
            format="json",
        )

        self.assertEqual(
            second_response.status_code,
            status.HTTP_400_BAD_REQUEST,
        )

    def test_password_reset_invalidates_existing_sessions(self):
        # Log in and obtain the original tokens.
        login_response = self.login()

        self.assertEqual(login_response.status_code, status.HTTP_200_OK)

        old_access = login_response.data["access"]
        old_refresh = login_response.cookies["refresh_token"].value

        # Generate a password reset token.
        reset_token = self.make_password_reset_token(self.user)

        # Reset the password.
        reset_response = self.client.post(
            self.RESET_PASSWORD_URL,
            {
                "token": reset_token,
                "new_password": "AnotherStrongPassword!2026",
            },
            format="json",
        )

        self.assertEqual(reset_response.status_code, status.HTTP_200_OK)

        # Confirm the user's token version increased.
        self.user.refresh_from_db()

        # The old access token must no longer authenticate.
        self.client.credentials(
            HTTP_AUTHORIZATION=f"Bearer {old_access}"
        )

        me_response = self.client.get("/api/v1/users/me/")

        self.assertEqual(
            me_response.status_code,
            status.HTTP_401_UNAUTHORIZED,
        )

        # Restore the old refresh cookie and attempt a refresh.
        self.client.credentials()

        self.client.cookies["refresh_token"] = old_refresh

        refresh_response = self.client.post(
            "/api/v1/auth/refresh/",
            {},
            format="json",
        )

        self.assertEqual(
            refresh_response.status_code,
            status.HTTP_401_UNAUTHORIZED,
        )

    def test_change_password_returns_fresh_tokens(self):
        login_response = self.login()

        old_access = login_response.data["access"]

        self.client.credentials(
            HTTP_AUTHORIZATION=f"Bearer {old_access}"
        )

        response = self.client.patch(
            self.CHANGE_PASSWORD_URL,
            {
                "old_password": "StrongPassword123!",
                "new_password": "AnotherStrongPassword!2026",
            },
            format="json",
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)

        self.assertIn("access", response.data)
        self.assertIn("refresh_token", response.cookies)

        # The old access token should now fail.
        old_token_response = self.client.get("/api/v1/users/me/")

        self.assertEqual(
            old_token_response.status_code,
            status.HTTP_401_UNAUTHORIZED,
        )

        # The newly issued access token should work.
        self.client.credentials(
            HTTP_AUTHORIZATION=f"Bearer {response.data['access']}"
        )

        new_token_response = self.client.get("/api/v1/users/me/")

        self.assertEqual(new_token_response.status_code, status.HTTP_200_OK)

    def test_get_user_profile(self):
        login_response = self.login()

        access_token = login_response.data["access"]

        self.client.credentials(
            HTTP_AUTHORIZATION=f"Bearer {access_token}"
        )

        response = self.client.get("/api/v1/users/me/")

        self.assertEqual(response.status_code, status.HTTP_200_OK)

        self.assertEqual(response.data["email"], self.user.email)
        self.assertEqual(response.data["id"], str(self.user.id))
        self.assertIn("full_name", response.data)
        self.assertIn("created_at", response.data)
        self.assertIn("profile_image_url", response.data)

    def test_patch_user_profile_updates_name(self):
        login_response = self.login()

        access_token = login_response.data["access"]

        self.client.credentials(
            HTTP_AUTHORIZATION=f"Bearer {access_token}"
        )

        response = self.client.patch(
            "/api/v1/users/me/",
            {
                "first_name": "Updated",
                "last_name": "Name",
            },
            format="json",
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)

        self.user.refresh_from_db()

        self.assertEqual(self.user.first_name, "Updated")
        self.assertEqual(self.user.last_name, "Name")
        self.assertEqual(response.data["full_name"], "Updated Name")

    def test_patch_cannot_update_read_only_fields(self):
        login_response = self.login()

        access_token = login_response.data["access"]

        original_email = self.user.email
        original_is_staff = self.user.is_staff

        self.client.credentials(
            HTTP_AUTHORIZATION=f"Bearer {access_token}"
        )

        response = self.client.patch(
            "/api/v1/users/me/",
            {
                "email": "attacker@example.com",
                "is_staff": not original_is_staff,
            },
            format="json",
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)

        self.user.refresh_from_db()

        self.assertEqual(self.user.email, original_email)
        self.assertEqual(self.user.is_staff, original_is_staff)

    @override_settings(CLOUDINARY_CLOUD_NAME="test-cloud")
    def test_patch_rejects_non_cloudinary_image_url(self):
        login_response = self.login()

        access_token = login_response.data["access"]

        self.client.credentials(
            HTTP_AUTHORIZATION=f"Bearer {access_token}"
        )

        response = self.client.patch(
            "/api/v1/users/me/",
            {
                "profile_image_url": "https://example.com/avatar.jpg",
            },
            format="json",
        )

        self.assertEqual(
            response.status_code,
            status.HTTP_400_BAD_REQUEST,
        )

        self.user.refresh_from_db()

        self.assertNotEqual(
            self.user.profile_image_url,
            "https://example.com/avatar.jpg",
        )

    @override_settings(CLOUDINARY_CLOUD_NAME="test-cloud")
    def test_patch_accepts_cloudinary_image_url(self):
        login_response = self.login()

        access_token = login_response.data["access"]

        self.client.credentials(
            HTTP_AUTHORIZATION=f"Bearer {access_token}"
        )

        image_url = (
            "https://res.cloudinary.com/test-cloud/"
            "image/upload/profile.jpg"
        )

        response = self.client.patch(
            "/api/v1/users/me/",
            {
                "profile_image_url": image_url,
            },
            format="json",
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)

        self.user.refresh_from_db()

        self.assertEqual(self.user.profile_image_url, image_url)

    @patch("apps.accounts.services.verify_google_credential")
    def test_google_login_creates_new_user(self, mock_verify):
        mock_verify.return_value = {
            "email": "newuser@gmail.com",
            "given_name": "John",
            "family_name": "Doe",
            "picture": "https://example.com/profile.jpg",
        }

        response = self.client.post(
            "/api/v1/auth/google/",
            {"credential": "valid-google-credential"},
            format="json",
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertIn("access", response.data)
        self.assertIn("refresh_token", response.cookies)

        user = User.objects.get(email="newuser@gmail.com")

        self.assertTrue(user.is_verified)
        self.assertTrue(user.is_active)
        self.assertFalse(user.has_usable_password())
        self.assertEqual(user.first_name, "John")
        self.assertEqual(user.last_name, "Doe")
        self.assertEqual(
            user.profile_image_url,
            "https://example.com/profile.jpg",
        )

        mock_verify.assert_called_once_with("valid-google-credential")

    @patch("apps.accounts.services.verify_google_credential")
    def test_google_login_existing_verified_user(self, mock_verify):
        mock_verify.return_value = {
            "email": self.user.email.upper(),
            "given_name": "John",
            "family_name": "Doe",
            "picture": "https://example.com/profile.jpg",
        }

        original_password = "ExistingPassword123!"
        self.user.set_password(original_password)
        self.user.save()

        response = self.client.post(
            "/api/v1/auth/google/",
            {"credential": "valid-google-credential"},
            format="json",
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertIn("access", response.data)
        self.assertIn("refresh_token", response.cookies)

        self.user.refresh_from_db()

        # Existing verified users retain their password.
        self.assertTrue(self.user.check_password(original_password))


    @patch("apps.accounts.services.verify_google_credential")
    def test_google_login_unverified_user_invalidates_old_password(
        self,
        mock_verify,
    ):
        old_password = "AttackerChosenPassword123!"

        self.user.is_verified = False
        self.user.set_password(old_password)
        self.user.token_version = 0
        self.user.save()

        mock_verify.return_value = {
            "email": self.user.email,
            "given_name": "John",
            "family_name": "Doe",
            "picture": "https://example.com/profile.jpg",
        }

        response = self.client.post(
            "/api/v1/auth/google/",
            {"credential": "valid-google-credential"},
            format="json",
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)

        self.user.refresh_from_db()

        self.assertTrue(self.user.is_verified)
        self.assertFalse(self.user.has_usable_password())
        self.assertFalse(self.user.check_password(old_password))
        self.assertEqual(self.user.token_version, 1)

    @patch("apps.accounts.services.verify_google_credential")
    def test_google_login_rejects_inactive_user(self, mock_verify):
        self.user.is_active = False
        self.user.save(update_fields=["is_active"])

        mock_verify.return_value = {
            "email": self.user.email,
            "given_name": "John",
            "family_name": "Doe",
            "picture": "https://example.com/profile.jpg",
        }

        response = self.client.post(
            "/api/v1/auth/google/",
            {"credential": "valid-google-credential"},
            format="json",
        )

        self.assertEqual(
            response.status_code,
            status.HTTP_403_FORBIDDEN,
        )

    @patch("apps.accounts.services.verify_google_credential")
    def test_google_login_rejects_invalid_credential(self, mock_verify):
        mock_verify.side_effect = ValueError("Invalid Google credential")

        response = self.client.post(
            "/api/v1/auth/google/",
            {"credential": "invalid-google-credential"},
            format="json",
        )

        self.assertEqual(
            response.status_code,
            status.HTTP_401_UNAUTHORIZED,
        )

        self.assertEqual(
            response.data["detail"],
            "Unable to authenticate with Google.",
        )

    @override_settings(CORS_ALLOWED_ORIGINS=["https://app.example"])
    def test_refresh_rejects_untrusted_origin(self):
        login_response = self.login()

        self.assertEqual(login_response.status_code, status.HTTP_200_OK)

        response = self.client.post(
            self.REFRESH_URL,
            HTTP_ORIGIN="https://evil.example",
        )

        self.assertEqual(
            response.status_code,
            status.HTTP_403_FORBIDDEN,
        )

    @override_settings(CORS_ALLOWED_ORIGINS=["https://app.example"])
    def test_refresh_accepts_trusted_origin(self):
        login_response = self.login()

        response = self.client.post(
            self.REFRESH_URL,
            HTTP_ORIGIN="https://app.example",
        )

        self.assertEqual(
            response.status_code,
            status.HTTP_200_OK,
        )

        self.assertIn("access", response.data)

    @override_settings(CORS_ALLOWED_ORIGINS=["https://app.example"])
    def test_logout_rejects_untrusted_origin(self):
        login_response = self.login()

        self.assertEqual(login_response.status_code, status.HTTP_200_OK)

        response = self.client.post(
            self.LOGOUT_URL,
            HTTP_ORIGIN="https://evil.example",
        )

        self.assertEqual(
            response.status_code,
            status.HTTP_403_FORBIDDEN,
        )

    @override_settings(CORS_ALLOWED_ORIGINS=["https://app.example"])
    def test_logout_accepts_trusted_origin(self):
        login_response = self.login()

        response = self.client.post(
            self.LOGOUT_URL,
            HTTP_ORIGIN="https://app.example",
        )

        self.assertEqual(
            response.status_code,
            status.HTTP_200_OK,
        )

        self.assertEqual(
            response.data["detail"],
            "Successfully logged out.",
        )

        self.assertEqual(
            response.cookies["refresh_token"]["max-age"],
            0,
        )

    @override_settings(REFRESH_COOKIE_SAMESITE="None",REFRESH_COOKIE_SECURE=True,)
    def test_login_refresh_cookie_attributes(self):
        response = self.login()

        self.assertEqual(response.status_code, status.HTTP_200_OK)

        cookie = response.cookies["refresh_token"]

        self.assertEqual(cookie["samesite"], "None")
        self.assertTrue(cookie["secure"])
        self.assertTrue(cookie["httponly"])
        self.assertEqual(cookie["path"], "/api/v1/auth/")

    def test_verify_email_with_real_token(self):
        user = User.objects.create_user(
            email="unverified@example.com",
            password="TestPassword123!",
            is_verified=False,
        )

        token = make_token(user, EMAIL_VERIFY_SALT)

        response = self.client.post(
            self.VERIFY_EMAIL_URL,
            {"token": token},
            format="json",
        )

        self.assertEqual(
            response.status_code,
            status.HTTP_200_OK,
        )

        user.refresh_from_db()

        self.assertTrue(user.is_verified)

        self.assertIn("access", response.data)
        self.assertIn("refresh_token", response.cookies)


    def test_get_user_profile_without_token_returns_401(self):
        response = self.client.get("/api/v1/users/me/")

        self.assertEqual(
            response.status_code,
            status.HTTP_401_UNAUTHORIZED,
        )

    def test_user_cannot_use_another_users_avatar(self):
        another_user = User.objects.create_user(
            email="another@example.com",
            password="TestPassword123!",
        )

        self.client.force_authenticate(user=self.user)

        image_url = (
            f"https://res.cloudinary.com/{settings.CLOUDINARY_CLOUD_NAME}"
            f"/image/upload/v123/ticketing_app/avatars/"
            f"user_{another_user.id}_avatar.jpg"
        )

        response = self.client.patch(
            self.USER_ME_URL,
            {"profile_image_url": image_url},
            format="json",
        )

        self.assertEqual(
            response.status_code,
            status.HTTP_400_BAD_REQUEST,
        )