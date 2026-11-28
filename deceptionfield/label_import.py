"""Validate an enrichment-v1 artifact in a separate CLI process and stage it for site approval."""
import argparse
import csv
import hashlib
import json
import os
from ipaddress import ip_network
from pathlib import Path
from pydantic import BaseModel, ConfigDict, Field
from typing import Literal


class Manifest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: Literal[1]
    kind: Literal["cidr-label"]
    extension_id: str = Field(pattern=r"^[a-z][a-z0-9.-]{0,79}$")
    input_schema: Literal["cidr-label.csv.v1"]
    output_fields: list[Literal["network_label"]] = Field(min_length=1,max_length=1)
    name: str = Field(min_length=1, max_length=80)
    site: str = Field(pattern=r"^[a-z][a-z0-9-]{0,49}$")
    data: str = Field(pattern=r"^[A-Za-z0-9_-]+\.csv$")


def validate(path):
    if path.stat().st_size > 16384:
        raise ValueError("Manifest exceeds 16 KiB")
    manifest = Manifest.model_validate_json(path.read_bytes())
    source = path.parent / manifest.data
    if source.resolve().parent != path.parent.resolve() or source.stat().st_size > 1024 * 1024:
        raise ValueError("Supply a local CSV up to 1 MiB")
    with source.open("r", encoding="utf-8-sig", newline="") as stream:
        reader = csv.reader(stream, strict=True)
        if next(reader, None) != ["cidr", "label"]:
            raise ValueError("Expected the header cidr,label")
        entries, errors = {}, []
        rejected = 0
        for line, row in enumerate(reader, 2):
            try:
                if len(row) != 2 or not 1 <= len(row[1].strip()) <= 100 or not row[1].isprintable():
                    raise ValueError("supply a network and a printable label of 1–100 characters")
                try:
                    net = str(ip_network(row[0].strip(), strict=True))
                except ValueError:
                    raise ValueError("invalid network prefix") from None
                label = row[1].strip()
                if net in entries and entries[net] != label:
                    raise ValueError("conflicting label for " + net)
                entries[net] = label
            except ValueError as exc:
                rejected += 1
                if len(errors) < 20:
                    errors.append(f"Line {line}: {exc}")
            if len(entries) > 4096:
                raise ValueError("At most 4096 distinct prefixes per artifact")
        if rejected:
            raise ValueError(f"{len(entries)} valid prefixes, {rejected} rejected rows. " + " / ".join(errors))
    if not entries:
        raise ValueError("Supply at least one network")
    rows = sorted(entries.items())
    digest = hashlib.sha256(json.dumps([manifest.extension_id, manifest.name, rows], ensure_ascii=True).encode()).hexdigest()
    return manifest, rows, digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("validate", "stage", "schema"))
    parser.add_argument("manifest", type=Path, nargs="?")
    args = parser.parse_args()
    if args.action == "schema":
        print(json.dumps(Manifest.model_json_schema(), indent=2))
        return
    if not args.manifest:
        parser.error("Provide the manifest path")
    try:
        manifest, rows, digest = validate(args.manifest)
        if args.action == "stage":
            os.environ.setdefault("DJANGO_SETTINGS_MODULE", "deceptionfield.settings")
            import django
            django.setup()
            from .models import Site, NetworkLabelSet
            if not Site.objects.filter(pk=manifest.site).exists():
                raise ValueError("Unknown site")
            NetworkLabelSet.objects.get_or_create(site_id=manifest.site, digest=digest,
                defaults=dict(name=manifest.name, entries=rows))
        print(f"{args.action}: {manifest.site} · {len(rows)} prefixes · sha256 {digest}")
    except (OSError, ValueError, csv.Error) as exc:
        parser.exit(2, f"{exc}\n")


if __name__ == "__main__":
    main()
