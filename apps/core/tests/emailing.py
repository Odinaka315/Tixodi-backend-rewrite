from unittest.mock import patch

from django.core import mail
from django.test import SimpleTestCase, override_settings

from apps.core.emailing import send_email


@override_settings(
    FRONTEND_URL="https://app.example.com",
    DEFAULT_FROM_EMAIL="noreply@example.com",
)
class SendEmailTests(SimpleTestCase):

    @patch("apps.core.emailing.render_to_string")
    def test_send_email_renders_both_templates(self, mock_render):
        mock_render.side_effect = [
            "Plain-text email",
            "<h1>HTML email</h1>",
        ]

        result = send_email(
            to="user@example.com",
            subject="Test email",
            template_name="verification",
            context={"name": "Test User"},
        )

        self.assertEqual(result, 1)
        self.assertEqual(len(mail.outbox), 1)

        email = mail.outbox[0]

        self.assertEqual(email.subject, "Test email")
        self.assertEqual(email.body, "Plain-text email")
        self.assertEqual(email.from_email, "noreply@example.com")
        self.assertEqual(email.to, ["user@example.com"])

        self.assertEqual(len(email.alternatives), 1)

        html_content, mimetype = email.alternatives[0]

        self.assertEqual(html_content, "<h1>HTML email</h1>")
        self.assertEqual(mimetype, "text/html")

        self.assertEqual(mock_render.call_count, 2)

        for call in mock_render.call_args_list:
            self.assertIn(
                "FRONTEND_URL",
                call.args[1],
            )
            self.assertEqual(
                call.args[1]["FRONTEND_URL"],
                "https://app.example.com",
            )