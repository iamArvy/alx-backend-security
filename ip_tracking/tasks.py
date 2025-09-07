from celery import shared_task
from django.utils import timezone
from datetime import timedelta
from django.db.models import Count

from .models import RequestLog, SuspiciousIP


@shared_task
def detect_suspicious_ips():
    now = timezone.now()
    one_hour_ago = now - timedelta(hours=1)

    # 1. Check request volume
    heavy_users = (
        RequestLog.objects.filter(timestamp__gte=one_hour_ago)
        .values("ip_address")
        .annotate(request_count=Count("id"))
        .filter(request_count__gt=100)
    )

    for entry in heavy_users:
        ip = entry["ip_address"]
        reason = f"Excessive requests: {entry['request_count']} in the past hour"
        SuspiciousIP.objects.get_or_create(ip_address=ip, defaults={"reason": reason})

    # 2. Check sensitive paths
    sensitive_paths = ["/admin", "/login"]

    sensitive_logs = RequestLog.objects.filter(
        timestamp__gte=one_hour_ago, path__in=sensitive_paths
    ).values("ip_address", "path")

    for log in sensitive_logs:
        ip = log["ip_address"]
        reason = f"Accessed sensitive path: {log['path']}"
        SuspiciousIP.objects.get_or_create(ip_address=ip, defaults={"reason": reason})
