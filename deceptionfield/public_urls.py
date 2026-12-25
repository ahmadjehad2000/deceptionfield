"""The paths strangers and agents reach: canary hits, the agents' wire and their downloads. `manager --only public`
serves these and nothing else (docs/reachability.md), so the internet meets a process that has no console to break into."""
from django.urls import path, re_path

from . import agentdownload, canaryhttp
from .wire import wire

# What the paths begin with: the bundled Caddy forwards these alone, and `console.networks` leaves them open.
PREFIXES = ("/c/", "/t/", "/w/", "/m/", "/l/", "/d/", "/a/", "/k/", "/wire/", "/agent/download/")

urlpatterns = [
    path("agent/download/<str:name>", agentdownload.download),
    re_path(r"^c/(?P<ident>[^/]*)(?:/(?P<rest>.*))?$", canaryhttp.hit),  # Public canary URLs; one path for all.
    re_path(r"^t/(?P<ident>[^/]*)/event$", canaryhttp.event),  # Signed log events about a honey identity.
    re_path(r"^w/(?P<ident>[^/]*)/event$", canaryhttp.web),  # Signed events of a web app trap's SDK.
    re_path(r"^m/(?P<ident>[^/]*)$", canaryhttp.mcp),  # AI-agent tripwires: a decoy MCP server.
    re_path(r"^l/(?P<ident>[^/]*)(?:/(?P<rest>.*))?$", canaryhttp.llm),  # A honey LLM key's endpoint.
    re_path(r"^d/(?P<ident>[^/]*)(?:/(?P<rest>.*))?$", canaryhttp.document),  # A canary document calling home.
    re_path(r"^a/(?P<ident>[^/]*)(?:/(?P<rest>.*))?$", canaryhttp.agent),  # A decoy agent card and its endpoint.
    re_path(r"^k/(?P<ident>[^/]*)(?:/(?P<rest>.*))?$", canaryhttp.kube),  # A kubeconfig token's decoy Kubernetes API.
    path("wire/<slug:operation>/", wire),
]
