from django.conf import settings
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.shortcuts import get_object_or_404, redirect
from pydantic import TypeAdapter

from .contracts import Name
from .models import DestinationProbe, DestinationRevision, Site
from .navigation import scope
from .microsoft_models import MicrosoftPlacement
from .targets import latest_targets
from .views import page, roles


@login_required
def destinations(request):
    grants = roles(request.user)
    if selected_site := scope(request, grants):
        grants = {s:r for s,r in grants.items() if s == selected_site}
    profiles = settings.CONFIG.get("destination_profiles", {})
    error = ""
    if request.method == "POST":
        site = request.POST.get("site")
        if grants.get(site) != "operator":
            raise PermissionDenied
        try:
            with transaction.atomic():
                Site.objects.select_for_update().get(pk=site)
                name = TypeAdapter(Name).validate_python(request.POST.get("name"))
                rev = DestinationRevision.objects.filter(site_id=site,name=name).order_by("-pk").first()
                if str(rev.pk if rev else 0) != request.POST.get("previous"):
                    raise ValueError("Destination changed. Review the latest revision.")
                op = request.POST.get("op")
                if op == "probe" and rev:
                    if not DestinationProbe.objects.filter(revision=rev,completed__isnull=True).exists():
                        DestinationProbe.objects.create(revision=rev,actor=request.user.username,authorized_by=request.user)
                elif op in ("save", "disable"):
                    if name in settings.CONFIG.get("destinations",{}):
                        raise ValueError("This name belongs to an installation-managed destination.")
                    profile = request.POST.get("profile") if op == "save" else rev.profile if rev else None
                    cfg = profiles.get(profile)
                    if op == "disable" and rev:
                        cfg = rev.config
                    if cfg and op == "save" and "sites" in cfg and site not in cfg["sites"]:
                        raise PermissionDenied
                    if not cfg or cfg.get("type") not in ("ndjson","elastic","signed-webhook"):
                        raise ValueError("Select an approved destination profile.")
                    if cfg["type"] == "signed-webhook":
                        if op == "save":
                            from .webhook import approved_profile
                            approved_profile(profile, site)
                        config = {"type": "signed-webhook", "url": cfg["url"]}
                    else:
                        keys = ("type","path") if cfg["type"]=="ndjson" else ("type","url","index","key_file")
                        config = {k:cfg[k] for k in (*keys, 'include_placement_owner', 'soc_context_sites', 'wazuh_readback') if k in cfg}
                    if not rev or (config,op=="save",profile)!=(rev.config,rev.enabled,rev.profile):
                        DestinationRevision.objects.create(site_id=site,name=name,profile=profile,config=config,
                            actor=request.user.username,enabled=op=="save")
                else:
                    raise ValueError("Unknown destination action.")
            return redirect("destinations")
        except ValueError as exc:
            error = str(exc)[:200]
    return page(request,"Destinations","destinations.html",error=error,profiles=[k for k,v in profiles.items() if "sites" not in v or any(grants.get(s)=="operator" for s in v["sites"])],
                microsoft_sources=MicrosoftPlacement.objects.filter(revision__sensor__site_id__in=grants).select_related("revision__sensor")[:100],
                legacy=settings.CONFIG.get("destinations",{}).keys() if grants else [],
                sites=[s for s,r in grants.items() if r=="operator"], revisions=latest_targets(grants),
                probes=DestinationProbe.objects.filter(revision__site_id__in=grants).select_related("revision").order_by("-pk")[:20])
