"""Collect a bounded projection of Google Cloud Admin Activity into manager storage."""
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
import hashlib
import json
import random
import re
import time

import httpx
from django.db import transaction

from .gcp_audit import parse_start
from .gcp_models import GcpAuditEvent, GcpAuditSource


ENDPOINT = "https://logging.googleapis.com/v2/entries:list"
# Cloud Logging exposes protoPayload as protobuf Any. A nested partial-response
# field mask is rejected by the provider. Project it locally before persistence.
FIELDS = "entries(logName,insertId,timestamp,receiveTimestamp,protoPayload),nextPageToken"
PAGE_SIZE = 20
MAX_BYTES = 2 * 1024 * 1024
MAX_EVENTS = 50000
MAX_WINDOW = timedelta(hours=1)
OVERLAP = timedelta(minutes=5)
SETTLE = timedelta(seconds=90)


class CollectionError(Exception):
    """Safe category for storage and operator diagnostics."""

    def __init__(self, reason, delay=0, received_at=None):
        super().__init__(reason)
        self.delay = delay
        self.received_at = received_at


def iso(value):
    return value.astimezone(timezone.utc).isoformat()


def log_name(project):
    return f"projects/{project}/logs/cloudaudit.googleapis.com%2Factivity"


def digest(value):
    return hashlib.sha256(json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def string(value, limit):
    if not isinstance(value, str) or not value or len(value) > limit or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise CollectionError("invalid_source_record")
    return value


def projection(entry, project, start, end):
    if entry.get("logName") != log_name(project):
        raise CollectionError("source_scope_mismatch")
    insert_id = string(entry["insertId"], 512)
    stamp = string(entry["timestamp"], 40)
    received_text = string(entry["receiveTimestamp"], 40)
    observed, received = parse_start(stamp), parse_start(received_text)
    if not start <= received < end:
        raise CollectionError("source_time_outside_window")
    payload = entry["protoPayload"]
    service = string(payload["serviceName"], 192)
    method = string(payload["methodName"], 256)
    code = payload.get("status", {}).get("code", 0)
    if type(code) is not int or not 0 <= code <= 16:
        raise CollectionError("invalid_source_record")
    return {"entry_id":digest([entry["logName"], stamp, insert_id]), "insert_id":insert_id, "observed_text":stamp,
            "observed":observed, "received":received, "service":service, "method":method, "status_code":code,
            "projection_sha256":digest([entry["logName"], stamp, received_text, insert_id, service, method, code])}


def retry_delay(header, attempt):
    seconds = None
    if header:
        try:
            seconds = float(int(header)) if header.isdigit() else (parsedate_to_datetime(header)-datetime.now(timezone.utc)).total_seconds()
        except (OverflowError, ValueError, TypeError):
            raise CollectionError("invalid_retry_after") from None
    if seconds is not None and seconds > 8:
        raise CollectionError("rate_limited_retry_later", delay=seconds, received_at=datetime.now(timezone.utc))
    return max(seconds or 0, (2 ** attempt) + random.random())


def read_page(client, token_file, body, sleep=time.sleep):
    for attempt in range(3):
        with token_file.open("rb") as file:
            raw = file.read(8193)
        if len(raw) > 8192:
            raise CollectionError("credential_invalid")
        token = raw.strip().decode("ascii")
        if not re.fullmatch(r"[A-Za-z0-9._~+/=-]+", token):
            raise CollectionError("credential_invalid")
        try:
            with client.stream("POST", ENDPOINT, params={"fields":FIELDS},
                               headers={"Authorization":"Bearer "+token,"Accept-Encoding":"identity"}, json=body) as reply:
                status = reply.status_code
                if status == 200:
                    if reply.headers.get("Content-Encoding", "identity").lower() != "identity":
                        raise CollectionError("unexpected_content_encoding")
                    content = bytearray()
                    for chunk in reply.iter_bytes(65536):
                        if len(content) + len(chunk) > MAX_BYTES:
                            raise CollectionError("response_too_large")
                        content.extend(chunk)
                    return json.loads(content)
                if status == 400 and "pageToken" in body:
                    raise CollectionError("page_token_rejected")
                if status not in (429, 500, 502, 503, 504):
                    raise CollectionError(f"provider_http_{status}")
                failure = f"provider_http_{status}"
                retry_after = reply.headers.get("Retry-After")
        except httpx.TransportError:
            failure, retry_after = "provider_unreachable", None
        delay = retry_delay(retry_after, attempt)
        if attempt == 2:
            raise CollectionError(failure, delay=delay, received_at=datetime.now(timezone.utc))
        sleep(delay)


def collect(source_id, fetch, now, pages):
    completed = 0
    for _ in range(pages):
        with transaction.atomic():
            source = GcpAuditSource.objects.select_for_update().get(pk=source_id)
            if source.retry_after and now < source.retry_after:
                raise CollectionError("provider_backoff_active")
            if not source.window_end:
                # Bound the first scan and each catch-up batch. Replay overlap by receive time.
                end = min(source.through + MAX_WINDOW, now - SETTLE)
                if end <= source.through:
                    break
                source.window_end = end
                source.save(update_fields=["window_end"])
            generation = source.generation
            start, end = max(source.start, source.through-OVERLAP), source.window_end
        body = {"resourceNames":[f"projects/{source.project}"], "pageSize":PAGE_SIZE, "orderBy":"timestamp desc",
                "filter":f'logName="{log_name(source.project)}" AND receiveTimestamp >= "{iso(start)}" AND receiveTimestamp < "{iso(end)}"'}
        if source.page:
            body["pageToken"] = source.page
        try:
            response = fetch(body)
            if not isinstance(response, dict):
                raise CollectionError("invalid_provider_response")
            entries = response.get("entries", [])
            token = response.get("nextPageToken", "")
            if not isinstance(entries, list) or len(entries) > PAGE_SIZE or not isinstance(token, str) or len(token) > 8192:
                raise CollectionError("invalid_provider_response")
            if token and token == source.page:
                raise CollectionError("page_token_cycle")
            projected = [projection(entry, source.project, start, end) for entry in entries]
            with transaction.atomic():
                locked = GcpAuditSource.objects.select_for_update().get(pk=source_id)
                if locked.generation != generation:
                    raise CollectionError("concurrent_collection")
                count = GcpAuditEvent.objects.filter(source=locked).count()
                for event in projected:
                    previous = GcpAuditEvent.objects.filter(source=locked, entry_id=event["entry_id"]).first()
                    if previous:
                        if previous.projection_sha256 != event["projection_sha256"]:
                            raise CollectionError("source_record_conflict")
                    else:
                        if count >= MAX_EVENTS:
                            raise CollectionError("source_capacity_exhausted")
                        GcpAuditEvent.objects.create(source=locked, **event)
                        count += 1
                locked.page = token
                locked.last_attempt = now
                locked.last_error = ""
                locked.retry_after = None
                if not token:
                    locked.through = end
                    locked.window_end = None
                    locked.last_success = now
                locked.generation += 1
                locked.save()
            completed += 1
            if not token and end >= now-SETTLE:
                break
        except (CollectionError, KeyError, ValueError, AttributeError, TypeError, OSError, RecursionError) as exc:
            reason = str(exc) if isinstance(exc, CollectionError) else "invalid_input_or_credential"
            with transaction.atomic():
                locked = GcpAuditSource.objects.select_for_update().get(pk=source_id)
                if locked.generation == generation:
                    locked.last_error, locked.last_attempt = reason, now
                    if isinstance(exc, CollectionError) and exc.delay:
                        try:
                            locked.retry_after = (exc.received_at or now) + timedelta(seconds=exc.delay)
                        except OverflowError:
                            locked.retry_after = datetime.max.replace(tzinfo=timezone.utc)
                    if reason == "page_token_rejected":
                        locked.page = ""
                    locked.generation += 1
                    locked.save()
            raise CollectionError(reason) from None
    return completed


def health(source, now):
    latest = GcpAuditEvent.objects.filter(source=source).order_by("-received").first()
    state = ("degraded" if source.last_error else "unknown" if not source.last_success else
             "stale" if now-source.through > OVERLAP+SETTLE else "current")
    return {"site":source.site_id, "project":source.project, "state":state, "reason":source.last_error,
            "through":iso(source.through), "last_complete":iso(source.last_success) if source.last_success else None,
            "last_attempt":iso(source.last_attempt) if source.last_attempt else None,
            "retry_after":iso(source.retry_after) if source.retry_after else None, "page_pending":bool(source.window_end),
            "newest_event_received":iso(latest.received) if latest else None}
