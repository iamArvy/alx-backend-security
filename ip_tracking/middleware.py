import datetime
from .models import RequestLog, BlockedIP
from django.http import HttpResponseForbidden
from django.core.cache import cache
from django_ip_geolocation.decorators import with_ip_geolocation

class RequestLoggingMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    @with_ip_geolocation
    def __call__(self, request):
        ip = request.META.get('HTTP_X_FORWARDED_FOR', '').split(',')[0] or request.META.get('REMOTE_ADDR')

           # Block if IP is in blacklist
        if BlockedIP.objects.filter(ip_address=ip).exists():
            return HttpResponseForbidden("Your IP has been blocked.")

        geo_data = cache.get(f"geo_{ip}")
        if not geo_data:
            loc = getattr(request, 'geolocation', None)
            geo_data = {
                "country": getattr(loc, 'country_name', None),
                "city": getattr(loc, 'city', None),
            }
            cache.set(f"geo_{ip}", geo_data, 60 * 60 * 24)

        # Log request
        RequestLog.objects.create(
            ip_address=ip,
            timestamp=datetime.now(),
            path=request.path,
            country=geo_data["country"],
            city=geo_data["city"]
        )

        response = self.get_response(request)
        return response
