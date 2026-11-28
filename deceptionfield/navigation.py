"""Site scope and return links shared by the server-rendered workspaces."""
from urllib.parse import urlencode
from importlib.metadata import version

from django.http import Http404
from .models import WorkspacePreference

WORKSPACES = {"IP Geolocation": "/geolocation/", "Configure": "/configure/", "Cases": "/cases/", "Placements": "/placements/", "Operations": "/operations/"}


def scope(request, grants):
    if "last_workspace" not in request.session:
        saved = WorkspacePreference.objects.filter(user=request.user).values("workspace", "site").first()
        request.session["last_workspace"] = saved["workspace"] if saved else ""
        request.session["workspace_site"] = saved["site"] if saved and saved["site"] in grants else ""
    selected = request.GET.get("site", request.session.get("workspace_site", ""))
    if selected and selected not in grants:
        if "site" in request.GET:
            raise Http404
        selected = ""
    if "site" not in request.GET and not selected and len(grants) == 1:
        selected = next(iter(grants))
    return selected


def scoped_url(path, site):
    return path + ("?" + urlencode({"site": site}) if site else "")


def queue_url(request, workspace, anchor=None):
    query = request.GET.copy()
    for field in ("mode", "location"):
        query.pop(field, None)
    url = WORKSPACES[workspace]
    if query:
        url += "?" + query.urlencode()
    return url + ("#row-" + anchor if anchor else "")


def shell(request, title, grants, workspace=None):
    if title in WORKSPACES:
        workspace = title
    if not workspace:
        if title in ("Deployments", "Configure deployment", "Commission placement", "Placements"):
            workspace = "Placements"
        elif title in ("Overview", "Fleet health", "Destinations", "Sensor runtime"):
            workspace = "Operations"
        else:
            workspace = "Cases"
    site = scope(request, grants)
    if request.path in ("/overview/", "/fleet/", "/destinations/", "/deployments/", "/observations/", "/findings/", "/placements/history/"):
        switch_path = request.path
    else:
        switch_path = WORKSPACES[workspace]
    filters = [(key, request.GET[key]) for key in ("q","audience","rule","disposition","sort","state","inventory","period","end","group","protocol") if request.GET.get(key)]
    primary = (("Investigations", "/cases/"), ("Deception", "/placements/"), ("Coverage", "/operations/"),
               ("Fleet", "/fleet/"), ("Integrations", "/destinations/"), ("Administration", "/configure/"))
    section = {"Cases": "Investigations", "Placements": "Deception", "Operations": "Coverage",
               "IP Geolocation": "Coverage", "Configure": "Administration"}[workspace]
    if request.path.startswith(("/fleet/", "/sensors/")):
        section = "Integrations" if request.resolver_match.url_name == "delivery" else "Fleet"
    elif request.path.startswith("/destinations/"):
        section = "Integrations"
    period = {k: request.GET[k] for k in ("period","end") if request.GET.get(k)}
    nav = []
    dashboard_fields = ("period","end","group","country","protocol","sensor","q")
    if request.path == "/geolocation/":
        filters_to_save = {k:request.GET[k][:100] for k in dashboard_fields if request.GET.get(k)}
        if filters_to_save != request.session.get("geo_filters") or site != request.session.get("geo_filter_site"):
            request.session["geo_filters"] = filters_to_save
            request.session["geo_filter_site"] = site
    for label,path in primary:
        params = {"site":site} if site else {}
        if label == "Coverage":
            params.update(period)
        nav.append((label, path + ("?" + urlencode(params) if params else "")))
    return dict(release_version=version("deceptionfield"), primary_section=section, switch_path=switch_path, switch_filters=filters, workspace=workspace, scope_site=site, grants=grants, switch_url=WORKSPACES[workspace],
                nav=nav, geography_url="/geolocation/?" + urlencode({
                    **(request.session.get("geo_filters", {}) if request.session.get("geo_filter_site") == site else {}),
                    **({"site": site} if site else {})}))


def remember(request, workspace, site):
    if (request.session.get("last_workspace"), request.session.get("workspace_site")) != (workspace, site):
        WorkspacePreference.objects.update_or_create(user=request.user, defaults={"workspace": workspace, "site": site})
        request.session["workspace_site"] = site
        request.session["last_workspace"] = workspace
