
import logging

from celery import shared_task
from django.conf import settings
from django.contrib.auth import get_user_model
from django.core import signing

from apps.core.emailing import send_email
from .tokens import (
    EMAIL_VERIFY_SALT,
    PASSWORD_RESET_SALT,
    make_token,
)

logger = logging.getLogger(__name__)


@shared_task(autoretry_for=(Exception,),retry_backoff=True,max_retries=3)
def send_verification_email(user_id):
    User = get_user_model()
    user = User.objects.filter(pk=user_id).first()

    if user is None or user.is_verified:
        return

    token = make_token(user, EMAIL_VERIFY_SALT)

    verification_url = (
        f"{settings.FRONTEND_URL.rstrip('/')}"
        f"/verify-email?token={token}"
    )

    send_email(
        to=user.email,
        subject="Verify your email address",
        template_name="verification",
        context={
            "user": user,
            "verification_url": verification_url,
        },
    )


@shared_task(autoretry_for=(Exception,),retry_backoff=10,max_retries=3)
def send_welcome_email(user_id: str):
    User = get_user_model()

    try:
        user = User.objects.get(pk=user_id)
    except User.DoesNotExist:
        logger.warning(
            "send_welcome_email skipped: user %s does not exist.",
            user_id,
        )
        return

    send_email(
        to=user.email,
        subject="Welcome to Ticketing App",
        template_name="welcome",
        context={
            "user": user,
        },
    )


@shared_task(autoretry_for=(Exception,),retry_backoff=10,max_retries=3)
def send_password_reset_email(user_id):
    User = get_user_model()

    try:
        user = User.objects.get(
            pk=user_id,
            is_active=True,
            is_verified=True,
        )
    except User.DoesNotExist:
        return

    token = signing.dumps(
        {
            "uid": str(user.id),
            "v": user.token_version,
        },
        salt=PASSWORD_RESET_SALT,
    )

    reset_url = (
        f"{settings.FRONTEND_URL.rstrip('/')}"
        f"/reset-password?token={token}"
    )

    send_email(
        to=user.email,
        subject="Reset your password",
        template_name="password_reset",
        context={
            "user": user,
            "reset_url": reset_url,
        },
    )
