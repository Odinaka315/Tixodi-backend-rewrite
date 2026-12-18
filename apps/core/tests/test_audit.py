from django.contrib.auth import get_user_model
from django.test import TestCase

from apps.core.models import AuditLog
from django.test import RequestFactory

from apps.core.audit import log_action

User = get_user_model()

class LogActionTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(
            email="logger@example.com",
            password="TestPassword123!",
        )
        self.factory = RequestFactory()

    def test_log_action_extracts_forwarded_ip(self):
        request = self.factory.post(
            "/api/v1/venues/",
            HTTP_X_FORWARDED_FOR="192.168.1.10, 10.0.0.5",
            REMOTE_ADDR="127.0.0.1",
        )

        audit_log = log_action(
            actor=self.user,
            action="venue.verified",
            target_type="venue",
            target_id="venue-123",
            request=request,
        )

        self.assertEqual(audit_log.ip_address, "192.168.1.10")

    def test_log_action_falls_back_to_remote_addr(self):
        request = self.factory.post(
            "/api/v1/venues/",
            REMOTE_ADDR="127.0.0.1",
        )

        audit_log = log_action(
            actor=self.user,
            action="venue.created",
            target_type="venue",
            target_id="venue-456",
            request=request,
        )

        self.assertEqual(audit_log.ip_address, "127.0.0.1")

    def test_log_action_without_request_has_no_ip(self):
        audit_log = log_action(
            actor=self.user,
            action="venue.created",
            target_type="venue",
            target_id="venue-789",
        )

        self.assertIsNone(audit_log.ip_address)

class AuditLogTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(
            email="audit@example.com",
            password="TestPassword123!",
        )

        self.audit_log = AuditLog.objects.create(
            actor=self.user,
            action="venue.verified",
            target_type="venue",
            target_id="venue-123",
            before={"is_verified": False},
            after={"is_verified": True},
        )

    def test_create_audit_log(self):
        audit_log = AuditLog.objects.create(
            actor=self.user,
            action="venue.created",
            target_type="venue",
            target_id="venue-456",
            after={"name": "Test Venue"},
        )

        self.assertEqual(audit_log.action, "venue.created")
        self.assertEqual(audit_log.actor, self.user)
        self.assertEqual(audit_log.target_type, "venue")
        self.assertEqual(audit_log.target_id, "venue-456")

    def test_editing_existing_audit_log_raises_error(self):
        self.audit_log.action = "venue.updated"

        with self.assertRaises(ValueError):
            self.audit_log.save()

    def test_deleting_audit_log_raises_error(self):
        with self.assertRaises(ValueError):
            self.audit_log.delete()

        self.assertTrue(
            AuditLog.objects.filter(pk=self.audit_log.pk).exists()
        )