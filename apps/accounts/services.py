from django.contrib.auth import get_user_model
from django.db import transaction, IntegrityError
from django.db.models.functions import Lower
from rest_framework.exceptions import ValidationError
from rest_framework_simplejwt.tokens import RefreshToken
from .tasks import send_verification_email
from django.conf import settings
from google.auth.transport import requests as google_requests
from google.oauth2 import id_token
from rest_framework.exceptions import PermissionDenied

# Import your existing Google credential verification helper here.
# It must be available as apps.accounts.services.verify_google_credential.
User = get_user_model()


def register_user(email: str, password: str, first_name: str, last_name: str):
    normalized_email = email.strip().lower()

    with transaction.atomic():
        # Lock matching user row to prevent concurrent signups for the same email
        existing_user = (
            User.objects.select_for_update()
            .annotate(lower_email=Lower("email"))
            .filter(lower_email=normalized_email)
            .first()
        )

        if existing_user is not None:

    # Scenario B guard: Deactivated accounts cannot be reused.
            if not existing_user.is_active:
                raise ValidationError(
                    {
                        "email": [
                            "This account is deactivated. Please contact support."
                        ]
                    }
                )

            # Scenario A: Already verified -> prompt to log in.
            if existing_user.is_verified:
                raise ValidationError(
                    {
                        "email": [
                            "An account with this email is already verified. Please log in."
                        ]
                    }
                )

            # Scenario B: Active but unverified -> reset credentials.
            existing_user.first_name = first_name
            existing_user.last_name = last_name
            existing_user.set_password(password)
            existing_user.token_version += 1
            existing_user.save(
                update_fields=[
                    "first_name",
                    "last_name",
                    "password",
                    "token_version",
                ]
            )
            user = existing_user
        else:
            # Scenario C: New user
            try:
                with transaction.atomic():  # inner savepoint, so the outer transaction survives the error
                    user = User.objects.create_user(
                        email=normalized_email, password=password,
                        first_name=first_name, last_name=last_name,
                    )
            except IntegrityError:
                raise ValidationError({"email": ["Could not complete registration. Please try again."]})

        # Dispatch only after the DB transaction commits so workers see the row
        transaction.on_commit(lambda: send_verification_email.delay(str(user.id)))

    return user




def issue_tokens(user):
    refresh = RefreshToken.for_user(user)

    # Include the user's current token version in both tokens.
    refresh["tv"] = user.token_version

    return {
        "refresh": str(refresh),
        "access": str(refresh.access_token),
    }

def request_password_reset(email):
    email = email.strip().lower()

    user = User.objects.annotate(
        normalized_email=Lower("email")
    ).filter(
        normalized_email=email,
        is_active=True,
        is_verified=True,
    ).first()

def reset_user_password(user, new_password):
    user.set_password(new_password)
    user.token_version += 1
    user.save(update_fields=["password", "token_version"])




def verify_google_credential(credential: str) -> dict:
    """Returns verified Google claims. Raises ValueError if invalid."""
    claims = id_token.verify_oauth2_token(
        credential, google_requests.Request(), settings.GOOGLE_CLIENT_ID
    )
    if not claims.get("email_verified"):
        raise ValueError("Google email is not verified")
    return claims



def google_login(credential):
    # Verify the Google credential and retrieve the user's Google profile.
    google_user = verify_google_credential(credential)

    email = google_user["email"].strip().lower()
    first_name = google_user.get("given_name", "")
    last_name = google_user.get("family_name", "")
    picture = google_user.get("picture")

    with transaction.atomic():
        # Look up an existing account using a case-insensitive email match.
        user = (
            User.objects.select_for_update()
            .annotate(normalized_email=Lower("email"))
            .filter(normalized_email=email)
            .first()
        )

        if user is not None:
            if not user.is_active:
                raise PermissionDenied("This account is unavailable.")

            # Google has verified ownership of this email.
            if not user.is_verified:
                user.set_unusable_password()
                user.is_verified = True
                user.token_version += 1

                user.save(
                    update_fields=[
                        "password",
                        "is_verified",
                        "token_version",
                    ]
                )

            return user

        # No existing account: create one with an unusable password.
        try:
            with transaction.atomic():
                user = User.objects.create_user(
                    email=email,
                    password=None,
                    first_name=first_name,
                    last_name=last_name,
                    profile_image_url=picture,
                    is_verified=True,
                )

            return user

        except IntegrityError:
            # Another request may have created this account simultaneously.
            # Re-fetch the account after the failed savepoint.
            user = (
                User.objects.select_for_update()
                .annotate(normalized_email=Lower("email"))
                .filter(normalized_email=email)
                .first()
            )

            if user is None:
                raise

            if not user.is_active:
                raise PermissionDenied("This account is unavailable.")

            # Apply the same takeover protection if the competing request
            # created an unverified account.
            if not user.is_verified:
                user.set_unusable_password()
                user.is_verified = True
                user.token_version += 1

                user.save(
                    update_fields=[
                        "password",
                        "is_verified",
                        "token_version",
                    ]
                )

            return user