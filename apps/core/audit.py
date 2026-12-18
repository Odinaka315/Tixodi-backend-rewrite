from apps.core.models import AuditLog


def log_action(
    actor,
    action,
    target_type,
    target_id,
    before=None,
    after=None,
    request=None,
):
    ip_address = None

    if request is not None:
        forwarded_for = request.META.get("HTTP_X_FORWARDED_FOR")

        if forwarded_for:
            ip_address = forwarded_for.split(",")[0].strip()
        else:
            ip_address = request.META.get("REMOTE_ADDR")

    return AuditLog.objects.create(
        actor=actor,
        action=action,
        target_type=target_type,
        target_id=str(target_id),
        before=before,
        after=after,
        ip_address=ip_address,
    )