"""Guided deployment authoring. Draft edits never change an active revision."""
import json
from copy import deepcopy

import yaml
from django import forms
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.http import HttpResponseBadRequest, HttpResponse
from django.shortcuts import get_object_or_404
from django.views.decorators.cache import never_cache
from pydantic import TypeAdapter

from .contracts import CAPABILITIES, PORTLESS, ExceptionRule, Listener, Name, Placement
from .services import operations, parse_manifest
from .views import allowed, page, role_of


class AssetForm(forms.Form):
    id = forms.CharField(label="Asset ID", max_length=63)
    content = forms.CharField(label="Synthetic content", strip=False, max_length=8192, widget=forms.Textarea)


class ListenerForm(forms.Form):
    id = forms.CharField(label="Listener ID")
    # File listeners come from the plan for agents with file-decoy; decoy-host and poison-watch listeners, which
    # list addresses or names instead of a port, are imported as YAML. Neither has a port to edit here.
    protocol = forms.ChoiceField(choices=[(p, p.upper()) for p in CAPABILITIES if p not in PORTLESS])
    port = forms.IntegerField(min_value=1, max_value=65535)
    banner = forms.CharField(required=False, max_length=512)
    peer_topology = forms.ChoiceField(required=False, label="Source address topology", choices=[
        ("", "Use adapter default"), ("direct", "Direct"), ("intermediary", "Intermediary"), ("unknown", "Unknown")])


class PlacementForm(forms.Form):
    id = forms.CharField(label="Placement ID")
    title = forms.CharField()
    listener = forms.ChoiceField()
    asset = forms.ChoiceField()
    audience = forms.ChoiceField(choices=[("restricted", "Restricted"), ("public", "Public")])
    owner = forms.CharField()
    path = forms.CharField(label="Route path")


class ExceptionForm(forms.Form):
    placement = forms.ChoiceField()
    peer = forms.GenericIPAddressField(label="Source address")
    reason = forms.ChoiceField(choices=[(v, v.title()) for v in ("scheduled scanner", "known preview")])
    owner = forms.CharField()
    start = forms.DateTimeField(label="Start (UTC)")
    expires = forms.DateTimeField(label="Expires (UTC)")


FORMS = {"assets": AssetForm, "listeners": ListenerForm, "placements": PlacementForm, "exceptions": ExceptionForm}
TYPES = {"listeners": Listener, "placements": Placement, "exceptions": ExceptionRule}


@login_required
@never_cache
def editor(request, name):
    s = get_object_or_404(allowed(request), pk=name)
    role = role_of(request,s.site_id)
    if "plan" not in operations(s) or role not in ("operator", "engineer"):
        raise PermissionDenied
    sections = list(FORMS)
    if role == "engineer":
        if not s.desired_id or s.retired:
            raise PermissionDenied
        sections = ["placements", "exceptions"]
    section = request.GET.get("section", sections[0])
    if section not in sections:
        raise PermissionDenied
    key = "manifest-draft:" + name
    saved = request.session.get(key)
    if request.method == "POST" and request.POST.get("action") == "discard":
        request.session.pop(key, None)
        from django.shortcuts import redirect
        return redirect("editor", name)
    source = s.desired.manifest if s.desired_id else dict(schema_version=1, site=s.site_id, sensor=s.pk,
                                                         assets={}, listeners=[], placements=[], exceptions=[])
    draft = deepcopy(saved["manifest"] if saved else source)
    generation = saved["generation"] if saved else s.generation
    if request.method == "GET" and request.GET.get("download") == "yaml":
        return HttpResponse(yaml.safe_dump(draft,sort_keys=False),content_type="application/yaml",
            headers={"Content-Disposition":f'attachment; filename="{s.pk}-deployment.yaml"'})
    entries = draft[section]
    rows = list(entries.items()) if section == "assets" else list(enumerate(entries))
    selected = request.GET.get("row", "")
    initial = {}
    if selected:
        match = next(((k, v) for k, v in rows if str(k) == selected), None)
        if match is None:
            return HttpResponseBadRequest("Draft entry no longer exists.")
        idx, value = match
        initial = dict(id=idx, content=value) if section == "assets" else value
    form = FORMS[section](request.POST if request.method == "POST" else None, initial=initial)
    for field, options in (("asset", draft["assets"]), ("listener", [x["id"] for x in draft["listeners"]]),
                           ("placement", [x["id"] for x in draft["placements"]])):
        if field in form.fields:
            form.fields[field].choices = [(v, v) for v in options]
    if selected and "id" in form.fields:
        form.fields["id"].disabled = True
    error = ""
    if request.method == "POST":
        action = request.POST.get("action")
        if request.POST.get("generation") != str(generation) or s.generation != generation:
            error = "The deployment changed. Your draft is preserved. Compare it with the current deployment before starting again."
        elif action == "import":
            try:
                imported = parse_manifest(request.POST.get("source",""))
                if (imported["site"],imported["sensor"]) != (s.site_id,s.pk):
                    raise ValueError("The manifest must name this site and sensor.")
                if role == "engineer" and any(imported[k]!=source.get(k) for k in imported if k not in sections):
                    raise PermissionDenied
                draft = imported
            except (ValueError,yaml.YAMLError) as exc:
                error = str(exc)[:500]
        elif action == "remove" and selected:
            del entries[idx]
        elif action == "save" and form.is_valid():
            try:
                values = form.cleaned_data
                if section == "assets":
                    asset = TypeAdapter(Name).validate_python(values["id"])
                    if not selected and asset in entries:
                        raise ValueError("That asset ID is already in the draft.")
                    entries[asset] = values["content"]
                else:
                    updated = {**initial, **values}
                    if section == "listeners" and not updated["peer_topology"]:
                        updated["peer_topology"] = None
                    item = TYPES[section].model_validate(updated).model_dump(mode="json", exclude_none=True)
                    if selected:
                        entries[idx] = item
                    elif "id" in item and any(row["id"] == item["id"] for row in entries):
                        raise ValueError("That ID is already in the draft.")
                    else:
                        entries.append(item)
            except ValueError as exc:
                error = str(exc)[:500]
        else:
            error = "Check the selected action and fields."
        if not error:
            if len(json.dumps(draft)) > 128000:
                return HttpResponseBadRequest("Draft exceeds 128 KB.")
            request.session[key] = {"manifest": draft, "generation": generation}
            from django.shortcuts import redirect
            return redirect(request.path + "?section=" + section)
    return page(request, "Configure deployment", "editor.html", sensor=s, sections=sections, section=section,
                rows=rows, selected=selected, form=form, generation=generation, error=error,
                stale=generation != s.generation, source=request.POST["source"] if error and "source" in request.POST else yaml.safe_dump(draft, sort_keys=False))
