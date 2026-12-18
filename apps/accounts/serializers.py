from django.contrib.auth.password_validation import validate_password as run_validators
from django.core.exceptions import ValidationError as DjangoValidationError
from rest_framework import serializers

from .services import register_user

from django.contrib.auth import authenticate
from rest_framework import serializers
from rest_framework.exceptions import AuthenticationFailed, PermissionDenied
from django.contrib.auth.password_validation import validate_password

from django.conf import settings


from django.contrib.auth import get_user_model

User = get_user_model()






class RegisterSerializer(serializers.Serializer):
    email = serializers.EmailField()
    password = serializers.CharField(
        write_only=True,
        min_length=8,
        style={"input_type": "password"},
    )
    first_name = serializers.CharField(max_length=100)
    last_name = serializers.CharField(max_length=100)

    def validate_password(self, value: str) -> str:
        try:
            run_validators(value)
        except DjangoValidationError as exc:
            raise serializers.ValidationError(list(exc.messages)) from exc
        return value

    def create(self, validated_data: dict):
        return register_user(
            email=validated_data["email"],
            password=validated_data["password"],
            first_name=validated_data["first_name"],
            last_name=validated_data["last_name"],
        )


class VerifyEmailSerializer(serializers.Serializer):
    token = serializers.CharField(required=True, allow_blank=False)

class LoginSerializer(serializers.Serializer):
    email = serializers.EmailField()
    password = serializers.CharField(
        write_only=True,
        style={"input_type": "password"},
    )

    def validate(self, attrs):
        email = attrs["email"].strip().lower()
        password = attrs["password"]

        request = self.context.get("request")

        user = authenticate(
            request=request,
            username=email,
            password=password,
        )

        # Check credentials before checking verification status.
        if user is None:
            raise AuthenticationFailed("Invalid email or password")

        if not user.is_verified:
            raise PermissionDenied(
                "Please verify your email address to access this account."
            )

        attrs["user"] = user
        return attrs


class ForgotPasswordSerializer(serializers.Serializer):
    email = serializers.EmailField()


class ResetPasswordSerializer(serializers.Serializer):
    token = serializers.CharField()
    new_password = serializers.CharField(
        write_only=True,
        min_length=8,
        style={"input_type": "password"},
    )

    def validate_new_password(self, value):
        try:
            validate_password(value)
        except DjangoValidationError as exc:
            raise serializers.ValidationError(list(exc.messages)) from exc

        return value


class ChangePasswordSerializer(serializers.Serializer):
    old_password = serializers.CharField(
        write_only=True,
        style={"input_type": "password"},
    )
    new_password = serializers.CharField(
        write_only=True,
        min_length=8,
        style={"input_type": "password"},
    )

    def validate(self, attrs):
        user = self.context["request"].user
        old_password = attrs["old_password"]
        new_password = attrs["new_password"]

        if not user.check_password(old_password):
            raise serializers.ValidationError({
                "old_password": ["Your current password is incorrect."]
            })

        if old_password == new_password:
            raise serializers.ValidationError({
                "new_password": [
                    "Your new password must differ from your current password."
                ]
            })

        try:
            validate_password(new_password, user=user)
        except DjangoValidationError as exc:
            raise serializers.ValidationError({
                "new_password": list(exc.messages)
            }) from exc

        return attrs

class GoogleLoginSerializer(serializers.Serializer):
    credential = serializers.CharField(
        required=True,
        allow_blank=False,
        trim_whitespace=True,
    )




class UserSerializer(serializers.ModelSerializer):
    full_name = serializers.SerializerMethodField()

    class Meta:
        model = User
        fields = [
            "id",
            "email",
            "is_verified",
            "is_staff",
            "full_name",
            "created_at",
            "first_name",
            "last_name",
            "profile_image_url",
        ]

        read_only_fields = [
            "id",
            "email",
            "is_verified",
            "is_staff",
            "full_name",
            "created_at",
        ]

    def get_full_name(self, obj):
        return f"{obj.first_name} {obj.last_name}".strip()

    def validate_profile_image_url(self, value):
        if not value:
            return value

        cloud_name = getattr(settings, "CLOUDINARY_CLOUD_NAME", "")

        if not cloud_name:
            raise serializers.ValidationError(
                "Cloudinary is not properly configured."
            )

        # Ensure the URL belongs to the correct Cloudinary account
        allowed_prefix = (
            f"https://res.cloudinary.com/{cloud_name}/image/upload/"
        )

        if not value.startswith(allowed_prefix):
            raise serializers.ValidationError(
                "Profile image must be hosted on Cloudinary."
            )

        # Ensure users can only use their own avatar
        user = self.instance

        if not user:
            raise serializers.ValidationError(
                "Unable to validate the profile image owner."
            )

        expected_public_id = (
            f"ticketing_app/avatars/user_{user.id}_avatar"
        )

        public_id_path = value[len(allowed_prefix):]

        if expected_public_id not in public_id_path:
            raise serializers.ValidationError(
                "You can only use your own profile image."
            )

        return value