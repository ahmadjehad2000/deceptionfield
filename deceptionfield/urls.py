from django.contrib.auth.views import LogoutView
from django.urls import path, re_path
from . import organization
from . import views, monitoring, editor, runtime, destinations
from . import commissioning, console, agentdownload, canaryhttp, mcp, signin
from .wire import wire
from .api import api, unmatched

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
    path("",views.findings),
    path("findings/<int:pk>/packet/", views.packet, name="packet"),
    path("findings/<int:pk>/intelligence/", views.intelligence_review, name="intelligence"),
    path("deployments/<slug:name>/configure/",editor.editor,name="editor"),path("deployments/<slug:name>/commission/", commissioning.start, name="commission"),
    path("deployments/<slug:name>/commission/<int:pk>/", commissioning.trace, name="commission-trace"),
    path("observations/",views.observations),path("observations/<int:pk>/",views.observations,name="observation"),
    path("destinations/",destinations.destinations,name="destinations"),path("placements/",views.placements),path("deployments/",views.deployments),
    path("sensors/<slug:name>/runtime/",runtime.runtime,name="runtime"),path("sensors/enroll/",views.enrollment),
    path("deployments/<slug:name>/",views.deployments,name="deployment"),path("fleet/",monitoring.fleet),path("sensors/<slug:name>/status/",monitoring.fleet,name="sensor-detail"),path("overview/",monitoring.overview,name="overview"),path("home/",monitoring.landing,name="home"),
    path("fleet/<slug:name>/<slug:destination>/",views.delivery,name="delivery"),path("wire/<slug:operation>/",wire)]

