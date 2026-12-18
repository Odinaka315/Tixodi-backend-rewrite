from django.conf import settings
from django.core.mail import EmailMultiAlternatives
from django.template.loader import render_to_string


def send_email(to, subject, template_name, context):
    """
    Send a multipart email using matching HTML and plain-text templates.

    Templates are loaded from:
        templates/emails/<template_name>.html
        templates/emails/<template_name>.txt
    """

    email_context = {
        **context,
        "FRONTEND_URL": settings.FRONTEND_URL,
    }

    html_template = f"emails/{template_name}.html"
    text_template = f"emails/{template_name}.txt"

    text_content = render_to_string(
        text_template,
        email_context,
    )

    html_content = render_to_string(
        html_template,
        email_context,
    )

    email = EmailMultiAlternatives(
        subject=subject,
        body=text_content,
        from_email=settings.DEFAULT_FROM_EMAIL,
        to=[to],
    )

    email.attach_alternative(html_content, "text/html")

    return email.send()