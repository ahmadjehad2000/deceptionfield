from django import forms
from django.contrib.auth.decorators import login_required
from django.core import signing
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.shortcuts import get_object_or_404, redirect
from django.utils import timezone
from datetime import timedelta

from .contracts import RuntimeProfile
from .models import RuntimeRevision, Sensor
from .views import allowed, page, role_of


class RuntimeForm(forms.Form):
    interval = forms.FloatField(label="Polling interval (seconds)", min_value=.1, max_value=15)
    max_events = forms.IntegerField(label="Maximum spooled events", min_value=1, max_value=2000000)
    max_bytes = forms.IntegerField(label="Maximum spool bytes", min_value=262144, max_value=4294967296)
    recovery_fresh_slots = forms.IntegerField(label="Fresh event slots per recovery batch", min_value=0, max_value=50)
    preferred_collector = forms.TypedChoiceField(label="Preferred collector", coerce=int)


@login_required
def runtime(request, name):
    sensor = get_object_or_404(allowed(request), pk=name)
    is_operator = role_of(request,sensor.site_id) == "operator"
    revisions = RuntimeRevision.objects.filter(sensor=sensor).order_by("-pk")
    latest = revisions.first()
    report = sensor.report.get("runtime") or {}
    capable = bool(report and sensor.seen and sensor.seen > timezone.now()-timedelta(seconds=30) and not sensor.retired)
    initial = latest.profile if latest else report.get("effective", {})
    form = RuntimeForm(request.POST or None, initial=initial)
    form.fields["preferred_collector"].choices = [(i, "Bootstrap collector" if i == 0 else f"Host fallback {i}")
                                                   for i in range(report.get("collector_count", 0))]
    error = ""
    ticket = ""
    members = []
    if request.method == "POST":
        if not is_operator:
            raise PermissionDenied
        with transaction.atomic():
            from .models import Site
            Site.objects.select_for_update().get(pk=sensor.site_id)
            locked = Sensor.objects.select_for_update().get(pk=sensor.pk)
            current = revisions.first()
            if not capable or locked.retired or locked.credential.startswith("!"):
                error = "A current, capable sensor is required."
            elif request.POST.get("previous") != str(current.pk if current else 0):
                error = "A newer profile exists. Review its settings before submitting."
            elif request.POST.get("op") in ("preview-group","apply-group"):
                if not current or (locked.report.get("runtime") or {}).get("applied") != current.pk:
                    error = "Wait until the canary reports the requested revision applied."
                else:
                    peers = Sensor.objects.filter(site_id=locked.site_id,group=locked.group,retired=False).exclude(
                        pk=locked.pk).exclude(credential__startswith="!").order_by("pk")
                    # Serialize publication of group revisions within the site.
                    for peer in peers:
                        head = RuntimeRevision.objects.filter(sensor=peer).order_by("-pk").first()
                        if (peer.report.get("runtime") and peer.seen and peer.seen > timezone.now()-timedelta(seconds=30)
                                and (not head or head.profile != current.profile)):
                            members.append([peer.pk,head.pk if head else 0])
                    scope = [request.user.pk,locked.pk,current.pk,members]
                    if request.POST.get("op") == "preview-group":
                        ticket = signing.dumps(scope,salt="runtime-group")
                    else:
                        try:
                            planned = signing.loads(request.POST.get("ticket",""),salt="runtime-group",max_age=600)
                        except signing.BadSignature:
                            planned = None
                        if planned != scope:
                            error = "Group membership or desired revisions changed. Preview again."
                        else:
                            RuntimeRevision.objects.bulk_create([RuntimeRevision(sensor_id=pk, profile=current.profile,
                                actor=request.user.username) for pk,_ in members])
                            return redirect("runtime",name)
            elif request.POST.get("op") == "restore":
                old = get_object_or_404(revisions, pk=request.POST.get("revision"))
                revisions.create(sensor=sensor, profile=old.profile, actor=request.user.username)
                return redirect("runtime", name)
            elif form.is_valid():
                profile = RuntimeProfile.model_validate(form.cleaned_data).model_dump()
                if not current or current.profile != profile:
                    revisions.create(sensor=sensor, profile=profile, actor=request.user.username)
                return redirect("runtime", name)
    return page(request,"Sensor runtime","runtime.html",sensor=sensor,form=form,error=error,latest=latest,
                members=members,ticket=ticket,revisions=revisions[:20],report=report,editable=is_operator and capable)
