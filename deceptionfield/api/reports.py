"""Monthly client reports (reports.py). Any role on the client lists them and downloads a ready one, the portal's
client viewer included; requesting, retrying and regenerating need a client admin or MSSP admin. Invisible is 404,
otherwise 403."""
from django.http import Http404, HttpResponse
from django.utils import timezone
from ninja import Router, Status
from ninja.errors import HttpError

from .. import access, reports, usage
from ..models import Client, ClientReport
from .clients import _admin_client
from .schemas import ReportDetail, ReportIn, ReportMailIn, ReportMailOut, ReportOut

router = Router(tags=["reports"])


def _out(report):
    return {"id": report.pk, "month": usage.month_text(report.month), "state": report.state, "reason": report.reason,
            "requested_by": report.requested_by, "created": report.created, "rendered": report.rendered,
            "sha256": report.sha256, "emailed": report.emailed, "email_result": report.email_result}


def _report(request, report_id, *without):
    """A report of a client the caller can see; 404 otherwise. `without` names the large fields not to load."""
    report = (ClientReport.objects.defer(*without)
              .filter(pk=report_id, client_id__in=list(access.client_roles(request.auth))).first())
    if report is None:
        raise Http404
    return report


@router.get("/clients/{slug}/reports", response=list[ReportOut])
def list_reports(request, slug: str):
    if slug not in access.client_roles(request.auth):
        raise Http404
    return [_out(report) for report in
            ClientReport.objects.filter(client_id=slug).defer("pdf", "data").order_by("-month")]


def _mail(client):
    from .. import config
    return {"recipients": client.report_recipients,
            "destination": config.value("reports.email_destination") if reports.mail_destination() else None}


@router.get("/clients/{slug}/reports/email", response=ReportMailOut)
def get_report_mail(request, slug: str):
    if slug not in access.client_roles(request.auth):
        raise Http404
    return _mail(Client.objects.get(pk=slug))


@router.put("/clients/{slug}/reports/email", response=ReportMailOut)
def set_report_mail(request, slug: str, body: ReportMailIn):
    """Who gets the monthly report by email: a client admin or the MSSP admin; audited."""
    from .. import audit
    from .common import service_errors

    _admin_client(request.auth, slug)
    with service_errors():
        recipients = reports.recipients_valid(body.recipients)
    client = Client.objects.get(pk=slug)
    if recipients != client.report_recipients:
        client.report_recipients = recipients
        client.save(update_fields=["report_recipients"])
        audit.record(request.auth.get_username(), "client.report_recipients.set", client=client, target_type="client",
                     target_id=slug, detail={"count": len(recipients)})
    return _mail(client)


@router.post("/clients/{slug}/reports", response={200: ReportOut, 201: ReportOut})
def request_report(request, slug: str, body: ReportIn):
    _admin_client(request.auth, slug)
    try:
        report, created = reports.request(Client.objects.get(pk=slug), usage.parse_month(body.month),
                                          request.auth.get_username(), timezone.now(), body.regenerate)
    except ValueError as exc:
        raise HttpError(422, str(exc)) from exc
    return Status(201 if created else 200, _out(report))


@router.get("/reports/{report_id}", response=ReportDetail)
def get_report(request, report_id: int):
    report = _report(request, report_id, "pdf")
    return {**_out(report), "client": report.client_id, "data": report.data}


@router.get("/reports/{report_id}/pdf")
def get_report_pdf(request, report_id: int):
    report = _report(request, report_id, "data")
    if report.state != "ready":
        raise HttpError(409, "The report is not ready")
    response = HttpResponse(bytes(report.pdf), content_type="application/pdf")
    response["Content-Disposition"] = f'attachment; filename="{report.client_id}-{usage.month_text(report.month)}.pdf"'
    return response
