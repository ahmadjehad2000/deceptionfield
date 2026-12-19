"""First-run setup routes. Status and administrator creation are unauthenticated; both POSTs close for good."""
from functools import wraps

from django.contrib.auth import login
from django.http import JsonResponse
from ninja import Router, Schema, Status
from ninja.decorators import decorate_view
from pydantic import Field

from .. import firstrun
from .common import service_errors

router = Router(tags=["setup"])
# Rejects NUL and other control characters; pydantic already refuses lone surrogates under a pattern.
TEXT = r"^[^\x00-\x1f\x7f]*$"


class SetupStatus(Schema):
    complete: bool
    admin_created: bool


class AdminIn(Schema):
    code: str
    username: str = Field(min_length=1, max_length=150, pattern=TEXT)
    password: str = Field(min_length=12, max_length=128, pattern=TEXT)


class AdminOut(Schema):
    username: str


def _until_complete(view):
    """404 once setup is complete, before authentication and body validation can answer otherwise."""
    @wraps(view)
    def wrapper(request, *args, **kwargs):
        if firstrun.is_complete():
            return JsonResponse({"detail": "Not found"}, status=404)
        return view(request, *args, **kwargs)
    return wrapper


@router.get("/setup", response=SetupStatus, auth=None)
def status(request):
    return {"complete": firstrun.is_complete(), "admin_created": firstrun.admin_created()}


@router.post("/setup/admin", response={201: AdminOut}, auth=None)  # No CSRF: the code is the secret.
@decorate_view(_until_complete)
def create_admin(request, body: AdminIn):
    with service_errors():
        user = firstrun.create_admin(body.code, body.username, body.password)
    login(request, user)
    return Status(201, {"username": user.get_username()})


@router.post("/setup/complete", response=SetupStatus)
@decorate_view(_until_complete)
def complete(request):
    with service_errors():
        firstrun.complete(request.auth)
    return {"complete": True, "admin_created": True}
