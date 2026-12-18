import pytest
from django.contrib.auth import get_user_model
from django.db import IntegrityError

User = get_user_model()


@pytest.mark.django_db
def test_create_user_lowercases_email_and_hashes_password():
    raw_password = "SuperSecretPassword123!"
    user = User.objects.create_user(
        email="User.Name@Example.COM",
        password=raw_password,
        first_name="Ada",
        last_name="Lovelace",
    )

    assert user.email == "user.name@example.com"
    assert user.password != raw_password
    assert user.check_password(raw_password) is True


@pytest.mark.django_db
def test_duplicate_email_different_case_raises_integrity_error():
    User.objects.create_user(
        email="alice@example.com",
        password="Password123!",
        first_name="Alice",
        last_name="Smith",
    )

    with pytest.raises(IntegrityError):
        User.objects.create_user(
            email="ALICE@EXAMPLE.COM",
            password="AnotherPassword123!",
            first_name="Alice",
            last_name="Clone",
        )


@pytest.mark.django_db
def test_create_user_without_password_has_unusable_password():
    user = User.objects.create_user(
        email="oauth.user@example.com",
        password=None,
        first_name="OAuth",
        last_name="User",
    )

    assert user.has_usable_password() is False