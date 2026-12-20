"""The one page left outside the console: a finding's handoff packet, a JSON download (intelligence.handoff).
Every other page of the manager is in the console (urls.moved)."""
from django.contrib.auth.decorators import login_required
from django.http import JsonResponse
from django.shortcuts import get_object_or_404

from . import access, evidence, intelligence
from .models import Finding, Sensor


def roles(user):
    return access.site_roles(user)


def allowed(request):
    return Sensor.objects.filter(site_id__in=roles(request.user)).select_related("desired")


def _withhold_label(request, site_id, canary):
    """A token's label is not a viewer's to read (evidence.sees_labels): in a canary block it becomes None, and
    who a log event's caller was (the honey principal) is left out of its detail."""
    if canary and not evidence.sees_labels(roles(request.user).get(site_id)):
        canary["label"] = None
        if isinstance(canary.get("detail"), dict):
            canary["detail"] = {name: value for name, value in canary["detail"].items()
                                if name not in evidence.CALLER_FIELDS}


@login_required
def packet(request, pk):
    finding = get_object_or_404(Finding.objects.select_related("evidence__revision", "evidence__sensor"),
                                pk=pk, evidence__sensor__in=allowed(request))
    data = intelligence.handoff(finding)
    _withhold_label(request, finding.evidence.sensor.site_id, data["canary"])
    name = f"INC-{finding.incident_id}-finding-{pk}-handoff.json"
    return JsonResponse(data, json_dumps_params={"indent": 2}, headers={
        "Cache-Control": "private, no-store", "Content-Disposition": f'attachment; filename="{name}"'})
