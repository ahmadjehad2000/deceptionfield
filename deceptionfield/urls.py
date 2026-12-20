from django.contrib.auth.views import LogoutView
from django.http import HttpResponsePermanentRedirect
from django.urls import path, re_path
from . import organization
from . import console, agentdownload, canaryhttp, mcp, signin, views
from .wire import wire
from .api import api, unmatched


def moved(target):
    """The manager's older pages live in the console now: a permanent redirect there, keeping the query string."""
    def view(request, **kwargs):
        query = request.META.get("QUERY_STRING", "")
        return HttpResponsePermanentRedirect(target.format(**kwargs) + ("?" + query if query else ""))
    return view


urlpatterns = [
    path("api/v1/", unmatched),  # Ahead of the API root, which would raise an HTML 404.
    path("api/v1/", api.urls),
    re_path(r"^api/v1/", unmatched),
    path("login/",console.SignIn.as_view()),path("login/verify/",signin.verify),path("login/enrol/",signin.enrol),path("login/passkey/",signin.passkey),path("logout/",LogoutView.as_view()),
    path("organization/login/",organization.start),path("organization/callback/",organization.callback),
    path("agent/download/<str:name>", agentdownload.download),
    re_path(r"^mcp/?$", mcp.endpoint),  # MCP over streamable HTTP: bearer token only.
    re_path(r"^c/(?P<ident>[^/]*)(?:/(?P<rest>.*))?$", canaryhttp.hit),  # Public canary URLs; one path for all.
    re_path(r"^t/(?P<ident>[^/]*)/event$", canaryhttp.event),  # Signed log events about a honey identity.
    re_path(r"^w/(?P<ident>[^/]*)/event$", canaryhttp.web),  # Signed events of a web app trap's SDK.
    re_path(r"^m/(?P<ident>[^/]*)$", canaryhttp.mcp),  # AI-agent tripwires: a decoy MCP server.
    re_path(r"^l/(?P<ident>[^/]*)(?:/(?P<rest>.*))?$", canaryhttp.llm),  # A honey LLM key's endpoint.
    re_path(r"^d/(?P<ident>[^/]*)(?:/(?P<rest>.*))?$", canaryhttp.document),  # A canary document calling home.
    re_path(r"^a/(?P<ident>[^/]*)(?:/(?P<rest>.*))?$", canaryhttp.agent),  # A decoy agent card and its endpoint.
    re_path(r"^k/(?P<ident>[^/]*)(?:/(?P<rest>.*))?$", canaryhttp.kube),  # A kubeconfig token's decoy Kubernetes API.
    path("app/", console.shell), re_path(r"^app/.*$", console.shell),
    path("findings/<int:pk>/packet/", views.packet, name="packet"),  # The handoff packet: a JSON download.
    path("wire/<slug:operation>/",wire),
    # The older pages, now in the console (tests/test_mfa.py and tests/test_gap_guards.py hold this list).
    path("", moved("/app/")), path("home/", moved("/app/")), path("overview/", moved("/app/ops")),
    path("findings/<int:pk>/intelligence/", moved("/app/ops/findings/{pk}/intelligence")),
    path("observations/", moved("/app/ops/observations")), path("observations/<int:pk>/", moved("/app/ops/observations/{pk}")),
    path("placements/", moved("/app/ops/placements")), path("destinations/", moved("/app/ops/destinations")),
    path("deployments/", moved("/app/ops/deployments")), path("deployments/<slug:name>/", moved("/app/ops/deployments/{name}")),
    path("deployments/<slug:name>/configure/", moved("/app/ops/deployments/{name}")),
    path("deployments/<slug:name>/commission/", moved("/app/ops/deployments/{name}/checks")),
    path("deployments/<slug:name>/commission/<int:pk>/", moved("/app/ops/deployments/{name}/checks/{pk}")),
    path("sensors/<slug:name>/runtime/", moved("/app/ops/sensors/{name}/runtime")),
    path("sensors/enroll/", moved("/app/ops/fleet")), path("fleet/", moved("/app/ops/fleet")),
    path("sensors/<slug:name>/status/", moved("/app/ops/fleet?q={name}")),
    path("fleet/<slug:name>/<slug:destination>/", moved("/app/ops/fleet/{name}/{destination}")),
]
