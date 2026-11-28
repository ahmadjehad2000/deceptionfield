"""Read-only Microsoft public-cloud audit APIs. Checkpoints belong to the caller."""
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from hashlib import sha256
import json
import math
import os
from pathlib import Path
import re
import stat
import time
from urllib.parse import parse_qsl, urlsplit

import httpx


SCOPES = {
    "sharepoint": "https://manage.office.com/.default",
    "blob": "https://api.loganalytics.io/.default",
    "entra": "https://graph.microsoft.com/.default",
}
OFFICE = "https://manage.office.com"
GRAPH = "https://graph.microsoft.com/v1.0/auditLogs/signIns"
GUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
MAX_BYTES = 8 * 1024 * 1024
MAX_CURSOR = 12_288
GRAPH_FIELDS = ("id", "createdDateTime", "userId", "userPrincipalName", "ipAddress", "status")
BLOB_FIELDS = (
    "TimeGenerated", "IngestedAt", "_ResourceId", "OperationName",
    "CorrelationId", "OperationCount", "Uri",
    "StatusCode", "RequesterObjectId", "CallerIpAddress",
)
BLOB_PAGE = 500


class MicrosoftApiError(Exception):
    """Safe for operator diagnostics. retry_after is a duration in seconds."""

    def __init__(self, reason, status_code=None, retry_after=None):
        super().__init__(reason)
        self.status_code = status_code
        self.retry_after = retry_after


def _guid(value):
    if not isinstance(value, str) or not GUID.fullmatch(value):
        raise MicrosoftApiError("invalid_identifier")
    return value.lower()


def _timestamp(value):
    if not isinstance(value, datetime) or value.utcoffset() is None:
        raise MicrosoftApiError("timezone_required")
    return value.astimezone(timezone.utc)


def _iso(value):
    return value.isoformat().replace("+00:00", "Z")


def _parsed(value):
    try:
        if not isinstance(value, str) or len(value) > 40:
            raise ValueError
        return _timestamp(datetime.fromisoformat(value))
    except (ValueError, OverflowError):
        raise MicrosoftApiError("invalid_provider_timestamp") from None


def _client():
    return httpx.Client(timeout=httpx.Timeout(15, connect=5), trust_env=False, follow_redirects=False)


def _retry_after(value):
    if value is None:
        return None
    try:
        if len(value) > 64:
            return None
        if value.isascii() and value.isdigit():
            return min(int(value), 86_400)
        return min(86_400, max(0, math.ceil((parsedate_to_datetime(value) - datetime.now(timezone.utc)).total_seconds())))
    except (TypeError, ValueError, OverflowError):
        return None


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _request(client, method, url, *, token=None, limit=MAX_BYTES, **kwargs):
    headers = {"Accept": "application/json", "Accept-Encoding": "identity"}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    deadline = time.monotonic() + 60
    try:
        with client.stream(method, url, headers=headers, **kwargs) as response:
            if response.status_code != 200:
                raise MicrosoftApiError(
                    f"provider_http_{response.status_code}", response.status_code,
                    _retry_after(response.headers.get("Retry-After")),
                )
            if response.headers.get("Content-Encoding", "identity").lower() != "identity":
                raise MicrosoftApiError("unexpected_encoding")
            length = response.headers.get("Content-Length")
            if length is not None and (not re.fullmatch(r"[0-9]{1,10}", length) or int(length) > limit):
                raise MicrosoftApiError("response_size_invalid")
            body = bytearray()
            for chunk in response.iter_bytes(chunk_size=None):
                if len(body) + len(chunk) > limit:
                    raise MicrosoftApiError("response_size_invalid")
                if time.monotonic() >= deadline:
                    raise MicrosoftApiError("provider_timeout")
                body.extend(chunk)
            if length is not None and len(body) != int(length):
                raise MicrosoftApiError("incomplete_response")
            return json.loads(body, object_pairs_hook=_unique), response.headers
    except httpx.HTTPError:
        raise MicrosoftApiError("provider_transport_error") from None
    except (ValueError, RecursionError):
        raise MicrosoftApiError("invalid_json_response") from None


def _token(value):
    if not isinstance(value, str) or len(value) > 32_768 or not re.fullmatch(r"[A-Za-z0-9._~+/\-=]+", value):
        raise MicrosoftApiError("invalid_access_token")
    return value


def acquire_token(kind, tenant, client_id, secret_file):
    """Read a client secret from a local file on each call and return an app-only token."""
    if kind not in SCOPES:
        raise MicrosoftApiError("invalid_source_kind")
    tenant, client_id = _guid(tenant), _guid(client_id)
    try:
        # Check the opened object. Nonblocking open also avoids hanging on a FIFO.
        fd = os.open(Path(secret_file), os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
        with os.fdopen(fd, "rb") as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or (os.name == "posix" and info.st_mode & 0o027):
                raise MicrosoftApiError("credential_file_not_private")
            raw = source.read(8193)
        if len(raw) > 8192:
            raise ValueError
        secret = raw.decode("utf-8").rstrip("\r\n")
        if not secret or any(not ch.isprintable() for ch in secret):
            raise ValueError
    except (ValueError, OSError, TypeError):
        raise MicrosoftApiError("credential_file_invalid") from None
    with _client() as client:
        doc, _ = _request(client, "POST", f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
                          limit=65_536, data={"grant_type": "client_credentials", "client_id": client_id,
                                              "client_secret": secret, "scope": SCOPES[kind]})
    if not isinstance(doc, dict) or str(doc.get("token_type", "")).lower() != "bearer":
        raise MicrosoftApiError("invalid_token_response")
    return _token(doc.get("access_token"))


def _state(cursor, context):
    if cursor is None or cursor == "":
        return {}
    if not isinstance(cursor, str) or len(cursor) > MAX_CURSOR:
        raise MicrosoftApiError("invalid_cursor")
    try:
        scope, state = json.loads(cursor, object_pairs_hook=_unique)
        if scope != context or not isinstance(state, dict) or not state:
            raise ValueError
        return state
    except (TypeError, ValueError, RecursionError):
        raise MicrosoftApiError("invalid_cursor") from None


def _link(value, host, paths):
    # Never send credentials to a URL supplied by the provider. Extract the bounded
    # continuation token and reconstruct every outbound request from constants.
    if (not isinstance(value, str) or len(value) > 8192 or not value.isascii()
            or any(ord(ch) <= 32 or ord(ch) == 127 for ch in value) or "\\" in value or "#" in value):
        raise MicrosoftApiError("unsafe_provider_link")
    try:
        uri = urlsplit(value)
        if uri.scheme != "https" or uri.netloc.lower() not in (host, host + ":443") or uri.path not in paths:
            raise ValueError
        return _unique(parse_qsl(uri.query, strict_parsing=True, keep_blank_values=True, max_num_fields=8))
    except ValueError:
        raise MicrosoftApiError("unsafe_provider_link") from None


def _page_token(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 4096 or not value.isascii() or not all(
            33 <= ord(ch) <= 126 for ch in value):
        raise MicrosoftApiError("invalid_page_token")
    return value


def _records(value, limit):
    if not isinstance(value, list) or len(value) > limit or any(not isinstance(row, dict) for row in value):
        raise MicrosoftApiError("invalid_or_oversize_page")
    return value


def _graph(client, token, start, end, state):
    if state and set(state) != {"token"}:
        raise MicrosoftApiError("invalid_cursor")
    params = {"$top": "100",
              "$filter": f"createdDateTime ge {_iso(start)} and createdDateTime le {_iso(end)}"}
    if state:
        params["$skiptoken"] = _page_token(state["token"])
    doc, _ = _request(client, "GET", GRAPH, params=params, token=token)
    if not isinstance(doc, dict) or "error" in doc:
        raise MicrosoftApiError("invalid_graph_response")
    rows = _records(doc.get("value"), 100)
    selected = []
    for row in rows:
        created = _parsed(row.get("createdDateTime"))
        if not start <= created <= end:
            raise MicrosoftApiError("source_time_outside_window")
        if created < end:
            selected.append({key: row[key] for key in GRAPH_FIELDS if key in row})
    following = None
    if "@odata.nextLink" in doc:
        query = _link(doc["@odata.nextLink"], "graph.microsoft.com", ["/v1.0/auditLogs/signIns"])
        following = {"token": _page_token(query.pop("$skiptoken", None))}
        if any(k not in ("$top", "$filter") or params[k] != v for k, v in query.items()):
            raise MicrosoftApiError("graph_query_changed")
    return selected, following


def _sharepoint(client, token, tenant, start, end, state):
    base = f"/api/v1.0/{tenant}/activity/feed"
    listing = base + "/subscriptions/content"
    if state and set(state) != {"token", "index", "digest"}:
        raise MicrosoftApiError("invalid_cursor")
    index = state.get("index", 0)
    if type(index) is not int or not 0 <= index < 2000:
        raise MicrosoftApiError("invalid_cursor")
    # The provider accepts whole UTC seconds. Filter rounded edge buckets by
    # contentCreated (availability), never by an individual record's event time.
    first = start.replace(microsecond=0)
    last = end.replace(microsecond=0) + timedelta(seconds=bool(end.microsecond))
    if last - first > timedelta(days=1):
        raise MicrosoftApiError("office_window_exceeds_24h")
    params = {"contentType": "Audit.SharePoint", "startTime": first.strftime("%Y-%m-%dT%H:%M:%S"),
              "endTime": last.strftime("%Y-%m-%dT%H:%M:%S")}
    page_token = state.get("token")
    if page_token is not None:
        params["nextPage"] = _page_token(page_token)
    descriptors, headers = _request(client, "GET", OFFICE + listing, params=params, token=token)
    pending = []
    for obj in _records(descriptors, 2000):
        item = obj.get("contentId")
        if not isinstance(item, str) or not item.isprintable() or not 1 <= len(item) <= 1024:
            raise MicrosoftApiError("invalid_content_id")
        # contentId is a separate opaque value. Permit one safe audit-object
        # segment and reconstruct the URL exclusively from the pinned host/path.
        uri = obj.get("contentUri")
        segment = uri.rsplit("/", 1)[-1] if isinstance(uri, str) else ""
        if segment in (".", "..") or not re.fullmatch(r"[A-Za-z0-9_$~.=-]{1,2048}", segment):
            raise MicrosoftApiError("unsafe_provider_link")
        path = base + "/audit/" + segment
        if _link(uri, "manage.office.com", [path]) or obj.get("contentType") != "Audit.SharePoint":
            raise MicrosoftApiError("unexpected_content_descriptor")
        created = _parsed(obj.get("contentCreated"))
        if not first <= created < last:
            raise MicrosoftApiError("source_time_outside_window")
        if start <= created < end:
            pending.append((item, path))
    next_token = None
    if "NextPageUri" in headers:
        query = _link(headers["NextPageUri"], "manage.office.com", [listing, listing.replace("/v1.0/", "/v1/")])
        next_token = _page_token(query.pop("nextPage", None))
        if query != {key: params[key] for key in ("contentType", "startTime", "endTime")}:
            raise MicrosoftApiError("office_query_changed")
    fingerprint = sha256(json.dumps([pending, next_token]).encode()).hexdigest()
    if state and (index and (state["digest"] != fingerprint or index >= len(pending))
                  or not index and state["digest"] is not None):
        raise MicrosoftApiError("office_page_changed")
    rows = []
    if pending:
        data, content_headers = _request(client, "GET", OFFICE + pending[index][1], token=token)
        if "NextPageUri" in content_headers:
            raise MicrosoftApiError("unexpected_content_continuation")
        rows = _records(data, 10_000)
        if any(_guid(row.get("OrganizationId")) != tenant for row in rows):
            raise MicrosoftApiError("source_tenant_mismatch")
    if index + 1 < len(pending):
        return rows, {"token": page_token, "index": index + 1, "digest": fingerprint}
    if next_token:
        return rows, {"token": next_token, "index": 0, "digest": None}
    return rows, None


def _blob(client, token, workspace, start, end, state):
    if state and set(state) != {"start", "end"}:
        raise MicrosoftApiError("invalid_cursor")
    lo, hi = (_parsed(state["start"]), _parsed(state["end"])) if state else (start, end)
    if not start <= lo < hi <= end:
        raise MicrosoftApiError("invalid_cursor")
    # The time filter applies to provider ingestion. Event time remains an
    # independent field, including late arrivals. Strip SAS query strings at source.
    query = (
        "StorageBlobLogs\n| where OperationName in ('GetBlob', 'GetBlobProperties')\n| extend IngestedAt = ingestion_time()\n"
        f"| where IngestedAt >= datetime({_iso(lo)}) and IngestedAt < datetime({_iso(hi)})\n"
        '| extend Uri = tostring(split(Uri, "?")[0])\n'
        f"| project {', '.join(BLOB_FIELDS)}\n| take {BLOB_PAGE + 1}"
    )
    doc, _ = _request(client, "POST", f"https://api.loganalytics.azure.com/v1/workspaces/{workspace}/query",
                      json={"query": query}, token=token)
    if not isinstance(doc, dict) or "error" in doc or not isinstance(doc.get("tables"), list) or len(doc["tables"]) != 1:
        raise MicrosoftApiError("partial_or_invalid_query")
    table = doc["tables"][0]
    if not isinstance(table, dict) or table.get("name") != "PrimaryResult":
        raise MicrosoftApiError("invalid_query_schema")
    columns = table.get("columns")
    if not isinstance(columns, list) or [c.get("name") for c in columns if isinstance(c, dict)] != list(BLOB_FIELDS) or len(columns) != len(BLOB_FIELDS):
        raise MicrosoftApiError("invalid_query_schema")
    rows = table.get("rows")
    if not isinstance(rows, list) or len(rows) > BLOB_PAGE + 1:
        raise MicrosoftApiError("invalid_query_rows")
    if len(rows) == BLOB_PAGE + 1:
        midpoint = lo + (hi - lo) // 2
        if midpoint <= lo:
            raise MicrosoftApiError("query_density_exceeds_resolution")
        return [], {"start": _iso(lo), "end": _iso(midpoint)}
    result = []
    for values in rows:
        if not isinstance(values, list) or len(values) != len(columns):
            raise MicrosoftApiError("invalid_query_row")
        row = dict(zip(BLOB_FIELDS, values, strict=True))
        if not lo <= _parsed(row["IngestedAt"]) < hi:
            raise MicrosoftApiError("source_time_outside_window")
        result.append(row)
    return result, ({"start": _iso(hi), "end": _iso(end)} if hi < end else None)


def fetch_page(kind, tenant, workspace, start, end, cursor, token):
    """Read one bounded page. Persist the returned records before advancing its cursor.

    Only None as a returned cursor means the window is exhausted. An empty record
    list can carry a continuation. SharePoint requires an active Audit.SharePoint
    subscription. All three adapters support the commercial public cloud only.
    """
    if kind not in SCOPES:
        raise MicrosoftApiError("invalid_source_kind")
    tenant = _guid(tenant)
    workspace = _guid(workspace) if kind == "blob" else ""
    start, end = _timestamp(start), _timestamp(end)
    if not start < end <= start + timedelta(days=1):
        raise MicrosoftApiError("invalid_window")
    context = sha256(json.dumps([kind, tenant, workspace, _iso(start), _iso(end)]).encode()).hexdigest()
    state = _state(cursor, context)
    token = _token(token)
    with _client() as client:
        if kind == "entra":
            rows, following = _graph(client, token, start, end, state)
        elif kind == "sharepoint":
            rows, following = _sharepoint(client, token, tenant, start, end, state)
        else:
            rows, following = _blob(client, token, workspace, start, end, state)
    return rows, json.dumps([context, following], separators=(",", ":")) if following else None
