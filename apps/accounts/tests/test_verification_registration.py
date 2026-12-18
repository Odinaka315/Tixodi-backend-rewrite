from unittest.mock import patch

import pytest
from django.contrib.auth import get_user_model
from django.urls import reverse
from rest_framework import status
from rest_framework.test import APIClient

from apps.accounts.tokens import make_token, read_token, EMAIL_VERIFY_SALT  # adjust import path if needed

User = get_user_model()

REGISTER_URL = "/api/v1/users/"
VERIFY_EMAIL_URL = "/api/v1/auth/verify-email"


@pytest.fixture
def api_client():
    return APIClient()


@pytest.mark.django_db
def test_register_new_user_returns_201_unverified_and_dispatches_email(
    api_client, django_capture_on_commit_callbacks
):
    payload = {
        "email": "newuser@example.com",
        "password": "StrongPassword123!",
        "first_name": "Ada",
        "last_name": "Lovelace",
    }

    with (
        patch("apps.accounts.services.send_verification_email.delay") as mock_delay,
        django_capture_on_commit_callbacks(execute=True),
    ):
        response = api_client.post(REGISTER_URL, payload, format="json")

    assert response.status_code == status.HTTP_201_CREATED
    assert "token" not in response.data

    user = User.objects.get(email="newuser@example.com")
    assert user.is_verified is False
    assert user.first_name == "Ada"
    assert user.last_name == "Lovelace"
    assert user.check_password("StrongPassword123!") is True
    mock_delay.assert_called_once_with(str(user.id))


@pytest.mark.django_db
def test_register_verified_email_returns_400(api_client):
    User.objects.create_user(
        email="verified@example.com",
        password="OriginalPassword123!",
        first_name="Grace",
        last_name="Hopper",
        is_verified=True,
    )

    payload = {
        "email": "VERIFIED@example.com",
        "password": "NewPassword123!",
        "first_name": "Grace",
        "last_name": "Hopper",
    }

    with patch("apps.accounts.services.send_verification_email.delay") as mock_delay:
        response = api_client.post(REGISTER_URL, payload, format="json")

    assert response.status_code == status.HTTP_400_BAD_REQUEST
    mock_delay.assert_not_called()


@pytest.mark.django_db
def test_register_unverified_email_again_updates_details_and_increments_token_version(
    api_client, django_capture_on_commit_callbacks
):
    existing_user = User.objects.create_user(
        email="pending@example.com",
        password="OldPassword123!",
        first_name="OldFirst",
        last_name="OldLast",
        is_verified=False,
    )
    initial_version = existing_user.token_version

    payload = {
        "email": "PENDING@example.com",
        "password": "UpdatedPassword123!",
        "first_name": "NewFirst",
        "last_name": "NewLast",
    }

    with (
        patch("apps.accounts.services.send_verification_email.delay") as mock_delay,
        django_capture_on_commit_callbacks(execute=True),
    ):
        response = api_client.post(REGISTER_URL, payload, format="json")

    assert response.status_code == status.HTTP_201_CREATED

    existing_user.refresh_from_db()
    assert existing_user.first_name == "NewFirst"
    assert existing_user.last_name == "NewLast"
    assert existing_user.check_password("UpdatedPassword123!") is True
    assert existing_user.token_version == initial_version + 1
    assert existing_user.is_verified is False
    mock_delay.assert_called_once_with(str(existing_user.id))


@pytest.mark.django_db
def test_valid_token_verifies_user_and_sends_welcome_email(
    api_client, django_capture_on_commit_callbacks
):
    user = User.objects.create_user(
        email="verifyme@example.com",
        password="Password123!",
        first_name="Linus",
        last_name="Torvalds",
        is_verified=False,
    )
    EMAIL_VERIFY_SALT = "tixodi.email-verify"
    token = make_token(user, EMAIL_VERIFY_SALT)

    with (
        patch("apps.accounts.views.send_welcome_email.delay") as mock_welcome_delay,
        django_capture_on_commit_callbacks(execute=True),
    ):
        response = api_client.post(VERIFY_EMAIL_URL, {"token": token}, format="json")

    assert response.status_code == status.HTTP_200_OK
    user.refresh_from_db()
    assert user.is_verified is True
    mock_welcome_delay.assert_called_once_with(str(user.id))


@pytest.mark.django_db
def test_garbage_token_returns_400_and_expired_token_returns_none(api_client):
    # 1. Garbage token via endpoint -> 400
    response = api_client.post(
        VERIFY_EMAIL_URL, {"token": "not-a-valid-token"}, format="json"
    )
    assert response.status_code == status.HTTP_400_BAD_REQUEST

    # 2. Expired token unit check with max_age=-1
    user = User.objects.create_user(
        email="expired@example.com",
        password="Password123!",
        first_name="Alan",
        last_name="Turing",
    )
    token = make_token(user, EMAIL_VERIFY_SALT)
    # Adjust salt argument if your make_token/read_token signature uses a custom salt
    assert read_token(token, salt="email-verification", max_age=-1) is None


@pytest.mark.django_db
def test_token_issued_before_reregistration_is_rejected_after_version_bump(
    api_client, django_capture_on_commit_callbacks
):
    user = User.objects.create_user(
        email="reissue@example.com",
        password="FirstPassword123!",
        first_name="First",
        last_name="Attempt",
        is_verified=False,
    )
    EMAIL_VERIFY_SALT = "tixodi.email-verify"
    stale_token = make_token(user, EMAIL_VERIFY_SALT)

    # Re-registering bumps token_version
    with (
        patch("apps.accounts.services.send_verification_email.delay"),
        django_capture_on_commit_callbacks(execute=True),
    ):
        rereg_response = api_client.post(
            REGISTER_URL,
            {
                "email": "reissue@example.com",
                "password": "SecondPassword123!",
                "first_name": "Second",
                "last_name": "Attempt",
            },
            format="json",
        )
    assert rereg_response.status_code == status.HTTP_201_CREATED

    # Stale token now has an outdated v claim -> 400
    with patch("apps.accounts.views.send_welcome_email.delay") as mock_welcome_delay:
        verify_response = api_client.post(
            VERIFY_EMAIL_URL, {"token": stale_token}, format="json"
        )

    assert verify_response.status_code == status.HTTP_400_BAD_REQUEST
    user.refresh_from_db()
    assert user.is_verified is False
    mock_welcome_delay.assert_not_called()