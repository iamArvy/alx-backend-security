from django.http import HttpResponse
from django.views.decorators.csrf import csrf_exempt
from ratelimit.decorators import ratelimit
from .utils import user_or_ip


@csrf_exempt
@ratelimit(key=user_or_ip, rate="10/m", method="POST", block=True)  # authenticated users
@ratelimit(key="ip", rate="5/m", method="POST", block=True)         # anonymous users
def login_view(request):
    if request.method == "POST":
        return HttpResponse("Login attempt")
    return HttpResponse("Login page")
