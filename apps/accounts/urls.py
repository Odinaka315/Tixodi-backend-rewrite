
from django.urls import path

from .views import (
    RegisterView,
    VerifyEmailView,
    LoginView,
    RefreshView,
    LogoutView,
    UserMeView,
    ForgotPasswordView,
    ResetPasswordView,
    ChangePasswordView,
    GoogleLoginView
)

urlpatterns = [
    path("users/", RegisterView.as_view(), name="user-register"),

    path("auth/verify-email/", VerifyEmailView.as_view(), name="verify-email"),
    path("auth/login/", LoginView.as_view(), name="login"),
    path("auth/refresh/", RefreshView.as_view(), name="token-refresh"),
    path("auth/logout/", LogoutView.as_view(), name="logout"),

    path("users/me/", UserMeView.as_view(), name="user-me"),
    path("auth/forgot-password/", ForgotPasswordView.as_view(), name="forgot-password"),
    path("auth/reset-password/", ResetPasswordView.as_view(), name="reset-password"),
    path("auth/me/change-password/", ChangePasswordView.as_view(), name="change-password"),
    path("auth/google/", GoogleLoginView.as_view(), name="google-login"),

]
