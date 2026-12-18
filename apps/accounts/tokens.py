from django.core import signing

EMAIL_VERIFY_SALT = "tixodi.email-verify"
EMAIL_VERIFY_MAX_AGE = 60 * 60 * 24      # 24 hours
PASSWORD_RESET_SALT = "tixodi.password-reset"
PASSWORD_RESET_MAX_AGE = 60 * 15         # 15 minutes


def make_token(user, salt):
    return signing.dumps({"uid": str(user.id), "v": user.token_version}, salt=salt)


def read_token(token, salt, max_age):
    """Returns the payload dict, or None if invalid or expired."""
    try:
        return signing.loads(token, salt=salt, max_age=max_age)
    except signing.BadSignature:  # SignatureExpired is a subclass
        return None