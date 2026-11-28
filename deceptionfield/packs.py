"""Verify a site-authorized document pack and install it through normal deployment intent."""
import hashlib
import json
from typing import Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from django.conf import settings
from django.db import transaction
from pydantic import Field, model_validator
import yaml

from .contracts import Contract, Manifest, Name, Short
from .models import PackInstallation, Sensor
from .services import change, parse_manifest, preview


class ResourceBudget(Contract):
    listeners: int = Field(ge=1, le=32)
    synthetic_bytes: int = Field(ge=1, le=128000)


class DocumentPack(Contract):
    format: Literal[1]
    name: Name
    revision: int = Field(ge=1)
    objective: Short
    owner: Short
    profile: Literal["document-https-v1"]
    interaction: Literal["bounded-document"]
    permissions: list[Literal["serve-synthetic-content"]] = Field(min_length=1, max_length=1)
    budget: ResourceBudget
    benign_causes: list[Short] = Field(min_length=1, max_length=8)
    detections: list[Literal["restricted-retrieval", "expired-reference", "isolated-credential-use"]] = Field(min_length=1, max_length=3)
    telemetry: list[Literal["GET", "HEAD", "credential"]] = Field(min_length=1, max_length=3)
    commissioning: Short
    cleanup: Short
    deployment: Manifest

    @model_validator(mode="after")
    def supported_profile(self):
        m = self.deployment
        if len(m.listeners) > self.budget.listeners or sum(len(v.encode()) for v in m.assets.values()) > self.budget.synthetic_bytes:
            raise ValueError("Deployment exceeds declared resource budget")
        if any(l.protocol != "https" for l in m.listeners) or not m.placements:
            raise ValueError("The document pack requires HTTPS listeners with placements")
        if any(p.render for p in m.placements):
            raise ValueError("This pack profile serves static synthetic assets")
        acts = {"GET", "HEAD"}
        rules = set()
        for p in m.placements:
            if p.expires:
                rules.add("expired-reference")
            if p.credential_digest:
                acts.add("credential")
                rules.add("isolated-credential-use")
            elif p.audience == "restricted":
                rules.add("restricted-retrieval")
        if set(self.telemetry) != acts or set(self.detections) != rules:
            raise ValueError("Declared observations and rules must match the placements")
        return self


def bounded_file(path, limit):
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if not data or len(data) > limit:
        raise ValueError("Invalid pack input size")
    return data


def unique_keys(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("Repeated JSON key")
        result[name] = value
    return result


def verified(site, sensor, key_name, pack_path, sig_path):
    key_file = settings.CONFIG.get("pack_keys", {}).get(site, {}).get(key_name)
    if not key_file:
        raise ValueError("Signing key is not approved for the selected site")
    key = serialization.load_pem_public_key(bounded_file(settings.CONFIG_PATH.parent / key_file, 4096))
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("Expected an Ed25519 pack key")
    raw = bounded_file(pack_path, 192000)
    sig = bounded_file(sig_path, 64)
    try:
        key.verify(sig, raw)
    except InvalidSignature:
        raise ValueError("Invalid pack signature") from None
    pack = DocumentPack.model_validate(json.loads(raw, object_pairs_hook=unique_keys))
    if (pack.deployment.site, pack.deployment.sensor) != (site, sensor):
        raise ValueError("Signed deployment scope differs from the selected site or sensor")
    return pack, raw, sig, hashlib.sha256(key.public_bytes_raw()).hexdigest()


@transaction.atomic
def install(sensor, pack, raw, sig, signer, expected, actor):
    sensor = Sensor.objects.select_for_update().get(pk=sensor.pk, site_id=pack.deployment.site)
    manifest = parse_manifest(yaml.safe_dump(pack.deployment.model_dump(mode="json")))
    digest = hashlib.sha256(raw).hexdigest()
    previous = PackInstallation.objects.filter(sensor=sensor, name=pack.name, number=pack.revision).first()
    if previous and previous.digest != digest:
        raise ValueError("Pack revision already identifies different signed bytes")
    if previous and sensor.desired_id == previous.deployment_id and not sensor.retired:
        return previous
    sensor = change(sensor.pk, "apply", actor, manifest=manifest, expected=expected)
    obj, _ = PackInstallation.objects.get_or_create(sensor=sensor, name=pack.name, number=pack.revision,
        defaults=dict(deployment_id=sensor.desired_id, digest=digest, signer=signer, signed_bytes=raw, signature=sig))
    return obj


def command(args, actor):
    pack, raw, sig, signer = verified(args.site, args.sensor, args.key, args.file, args.signature)
    sensor = Sensor.objects.get(pk=args.sensor, site_id=args.site)
    if args.operation == "preview":
        manifest = parse_manifest(yaml.safe_dump(pack.deployment.model_dump(mode="json")))
        return {"generation": sensor.generation, "pack": pack.name, "revision": pack.revision,
                "sha256": hashlib.sha256(raw).hexdigest(), "diff": preview(sensor, manifest)}
    if args.generation is None:
        raise ValueError("Apply requires the generation returned by preview")
    installed = install(sensor, pack, raw, sig, signer, args.generation, actor)
    return {"pack": installed.name, "revision": installed.number, "desired_revision": installed.deployment_id,
            "sha256": installed.digest, "signer": installed.signer}
