from django.conf import settings
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.shortcuts import redirect
from pydantic import TypeAdapter

from . import destconfig
from .contracts import Name
from .models import DestinationProbe, DestinationRevision, Organization, Site
from .notify import RECORD_TYPES
from .targets import latest_targets
from .views import page, roles


MSSP_UNRESTRICTED = "In MSSP mode, use a destination profile restricted to sites."


def _mssp():
    return Organization.objects.filter(pk="default", mode="mssp").exists()


@login_required
def destinations(request):
    grants = roles(request.user)
    profiles = settings.CONFIG.get("destination_profiles", {})
    # In MSSP mode an unrestricted profile is a destination every client's operator can pick, so it would mix clients' data.
    mssp = _mssp()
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
                        DestinationProbe.objects.create(revision=rev,actor=request.user.username)
                elif op in ("save", "disable"):
                    if name in settings.CONFIG.get("destinations",{}):
                        raise ValueError("This name belongs to an installation-managed destination.")
                    profile = request.POST.get("profile") if op == "save" else rev.profile if rev else None
                    cfg = profiles.get(profile)
                    if op == "disable" and rev:
                        cfg = rev.config
                    if cfg and op == "save" and "sites" in cfg and site not in cfg["sites"]:
                        raise PermissionDenied
                    if cfg and op == "save" and mssp and "sites" not in cfg:
                        raise ValueError(MSSP_UNRESTRICTED)
                    if not cfg or cfg.get("type") not in RECORD_TYPES or (op == "save" and "clients" in cfg):
                        raise ValueError("Select an approved destination profile.")
                    # A disable keeps the stored config; a save takes the host profile as destconfig validates it.
                    config = cfg if op == "disable" and rev else destconfig.merge(cfg, {})
                    if not rev or (config,op=="save",profile)!=(rev.config,rev.enabled,rev.profile):
                        DestinationRevision.objects.create(site_id=site,name=name,profile=profile,config=config,
                            options=config.get("options", {}),actor=request.user.username,enabled=op=="save")
                else:
                    raise ValueError("Unknown destination action.")
            return redirect("destinations")
        except ValueError as exc:
            error = str(exc)[:200]
    return page(request,"Destinations","destinations.html",error=error,profiles=[k for k,v in profiles.items() if v.get("type") in RECORD_TYPES and "clients" not in v and (("sites" not in v and not mssp) or "sites" in v and any(grants.get(s)=="operator" for s in v["sites"]))],
                legacy=settings.CONFIG.get("destinations",{}).keys() if grants else [],
                sites=[s for s,r in grants.items() if r=="operator"], revisions=latest_targets(grants),
                probes=DestinationProbe.objects.filter(revision__site_id__in=grants).select_related("revision").order_by("-pk")[:20])
