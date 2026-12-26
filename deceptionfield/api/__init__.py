"""Versioned REST API. Every route accepts a session (with CSRF) or a bearer token."""
import logging

from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied, SuspiciousOperation
from django.db import DataError
from django.http import Http404, JsonResponse
from django.views.decorators.csrf import csrf_exempt
from ninja import NinjaAPI
from ninja.errors import ValidationError

from . import (account, audit, operations, breadcrumbs, campaigns, canaries, captures, feeds, settings, clients, destinations, detections, findings, fleet, incidents,
               invitations, me, insights, monitoring, onboarding, org, packs, payloads, reports, setup, sources, usage)
from .. import approvals, mfa
from .auth import FeedBasicAuth, SessionAuth, TokenAuth
from ..middleware import NUL_REFUSED
from .common import FORBIDDEN

logger = logging.getLogger(__name__)

api = NinjaAPI(title="deceptionfield API", version="1", urls_namespace="api-v1",
               auth=[TokenAuth(), FeedBasicAuth(), SessionAuth()], docs_decorator=login_required)


@api.exception_handler(Http404)
def not_found(request, exc):
    return api.create_response(request, {"detail": "Not found"}, status=404)


@api.exception_handler(ValidationError)
def invalid(request, exc):
    parts = [f"{'.'.join(str(p) for p in e.get('loc', ()) if p != 'body')}: {e.get('msg', 'invalid')}" for e in exc.errors]
    return api.create_response(request, {"detail": "; ".join(parts) or "Invalid request"}, status=422)


@api.exception_handler(SuspiciousOperation)  # Includes a body over DATA_UPLOAD_MAX_MEMORY_SIZE.
def bad_request(request, exc):
    return api.create_response(request, {"detail": "Bad request"}, status=400)


@api.exception_handler(PermissionDenied)
def denied(request, exc):
    return api.create_response(request, {"detail": FORBIDDEN}, status=403)


@api.exception_handler(mfa.StepUpRequired)
def step_up_required(request, exc):
    token = getattr(request, "token_scope", None) is not None
    detail = ("This works only from a console session with a recent second factor, not with an API token" if token else
              "Confirm with your second factor: this change needs one given in the last 15 minutes")
    return api.create_response(request, {"detail": detail, "code": "step_up_required"}, status=403)


@api.exception_handler(approvals.Needed)
def approval_needed(request, exc):
    return api.create_response(request, {
        "detail": f"Another MSSP admin has to approve this first (request {exc.approval.pk}, Settings, Approvals). Then do it "
                  "again within an hour", "code": "approval_required", "approval": exc.approval.pk}, status=409)


@api.exception_handler(DataError)
def data_error(request, exc):
    """PostgreSQL refuses a NUL in text and in JSON (API-385): the request was bad, not the server."""
    if "NUL" in str(exc) or "Unicode escape" in str(exc):
        return api.create_response(request, {"detail": NUL_REFUSED}, status=400)
    return server_error(request, exc)


@api.exception_handler(Exception)
def server_error(request, exc):
    logger.error("Unhandled API error: %s %s", request.method, request.path, exc_info=exc)
    return api.create_response(request, {"detail": "Server error"}, status=500)


@csrf_exempt  # Nothing is changed, and an unknown path must not answer with a CSRF page.
def unmatched(request):
    """Catch-all for paths under the API that no route matches; see urls.py."""
    return JsonResponse({"detail": "Not found"}, status=404)


api.add_router("", org.router)  # /org and /branding
api.add_router("", setup.router)  # /setup
api.add_router("", invitations.router)  # /invitations/accept and /clients/{slug}/invitations
api.add_router("", onboarding.router)  # /clients/{slug}/profile and /plan
api.add_router("", canaries.router)  # /clients/{slug}/canaries and /canaries/{token_id}/disable and /enable
api.add_router("", incidents.router)  # /clients/{slug}/incidents and /incidents[/{id}[/acknowledge|/resolve]]
api.add_router("", destinations.router)  # /destinations, /destination-profiles, /clients/{slug}/routing, /deliveries
api.add_router("", monitoring.router)  # /monitoring/overview and /clients/{slug}/monitoring
api.add_router("", reports.router)  # /clients/{slug}/reports and /reports/{report_id}[/pdf]
api.add_router("", usage.router)  # /usage and /usage.csv
api.add_router("", payloads.router)  # /payloads/{sha256}
api.add_router("", breadcrumbs.router)  # /clients/{slug}/breadcrumbs
api.add_router("", sources.router)  # /sources[/{ip}] and /enrichment
api.add_router("", insights.router)  # /insights
api.add_router("", detections.router)  # /detections[/...]
api.add_router("", packs.router)  # /packs[/...] and /incidents/{id}/packs[/...]
api.add_router("", settings.router)  # /settings[/keys/{key}|/sections/{name}]
api.add_router("", feeds.router)  # /feeds/... (pull-only exports and their settings)
api.add_router("", campaigns.router)  # /campaigns (sources grouped across clients)
api.add_router("", captures.router)  # /findings/{id}/captures, /captures/{id}[/transcript], /capture-setup/{os}
api.add_router("/me", me.router)
api.add_router("", operations.router)  # /operations/... (the older manager pages, for site roles)
api.add_router("", account.router)  # /me/mfa[/...] and /users[/{username}/mfa/reset]
api.add_router("/clients", clients.router)
api.add_router("/findings", findings.router)
api.add_router("/sensors", fleet.router)
api.add_router("/audit", audit.router)
urls = api.urls
