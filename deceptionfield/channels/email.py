"""Email over SMTP with STARTTLS (required: no TLS, no credentials sent), then AUTH, one message per notice."""
from __future__ import annotations

import json
import smtplib
import ssl
from email.message import EmailMessage
from datetime import datetime, timezone
from email.utils import format_datetime, make_msgid


from .. import destconfig
from . import SPENT, TIMEOUT, check_host, facts, headline, link, now, spent, unreachable

NO_STARTTLS = ("rejected", "STARTTLS unavailable")


def message(body: dict, config: dict) -> EmailMessage:
    """The notice as a plain-text email: subject `[DF-INC-<uid>] <severity> <event>`, the facts, then the body."""
    mail = EmailMessage()
    mail["Subject"] = f"[DF-INC-{body['incident']['uid']}] {body['snapshot']['severity']} {body['event']}"
    mail["From"] = config["sender"]
    mail["To"] = ", ".join(config["options"]["to"])
    mail["Date"] = format_datetime(datetime.now(timezone.utc))  # `+0000`: a time zone, where `-0000` states none.
    mail["Message-ID"] = make_msgid(domain=config["sender"].rsplit("@", 1)[1])
    lines = [headline(body), ""] + [f"{label}: {value}" for label, value in facts(body)]
    url = link(body)
    if url:
        lines += ["", url]
    lines += ["", "Notice:", json.dumps(body, indent=2)]
    mail.set_content("\n".join(lines))
    return mail


def _smtp_outcome(code: int, reason: str) -> tuple[str, str]:
    return ("delayed" if 400 <= code < 500 else "rejected", reason)


class _NoStartTLS(Exception):
    pass


def _prepare(config: dict) -> tuple[str, ssl.SSLContext]:
    """Check the address and read the password and CA: what fails here raises (export.work delays the batch)."""
    check_host(config)
    password = destconfig.secret(config, "password_file")
    cafile = destconfig.file_path(config, "ca_file") if config.get("ca_file") else None
    return password, ssl.create_default_context(cafile=cafile)


def _open(config: dict, prepared: tuple[str, ssl.SSLContext]) -> smtplib.SMTP:
    """A logged-in SMTP session over STARTTLS; _NoStartTLS when the server offers none (nothing was sent)."""
    password, context = prepared
    smtp = smtplib.SMTP(config["host"], config["port"], timeout=TIMEOUT)
    try:
        smtp.ehlo()
        if not smtp.has_extn("starttls"):
            raise _NoStartTLS
        smtp.starttls(context=context)
        smtp.ehlo()
        smtp.login(config["user"], password)
    except BaseException:
        smtp.close()
        raise
    return smtp


def send_mail(config: dict, mail: EmailMessage) -> tuple[str, str]:
    """Send one prepared message through the destination's server (scheduled reports): an Outcome. A refused
    address or a missing secret raises, as in send."""
    prepared = _prepare(config)
    try:
        with _open(config, prepared) as smtp:
            smtp.send_message(mail)
        return ("acknowledged", "")
    except _NoStartTLS:
        return NO_STARTTLS
    except smtplib.SMTPAuthenticationError:
        return ("rejected", "SMTP authentication failed")
    except smtplib.SMTPNotSupportedError:
        return ("rejected", "SMTP authentication unavailable")
    except smtplib.SMTPRecipientsRefused:
        return ("rejected", "SMTP recipients refused")
    except smtplib.SMTPResponseException as failed:
        return _smtp_outcome(failed.smtp_code, f"SMTP {failed.smtp_code}")
    except (smtplib.SMTPException, OSError) as error:
        return unreachable(error)


def send(config: dict, bodies: list[dict]) -> list:
    prepared = _prepare(config)
    results = []
    start = now()
    try:
        with _open(config, prepared) as smtp:
            for item in bodies:
                if spent(start):  # The batch's send time is used up: the rest wait, unsent.
                    results += [SPENT] * (len(bodies) - len(results))
                    break
                try:
                    smtp.send_message(message(item, config))
                    results.append(("acknowledged", ""))
                except smtplib.SMTPRecipientsRefused:
                    results.append(("rejected", "SMTP recipients refused"))
                except (smtplib.SMTPSenderRefused, smtplib.SMTPDataError) as refused:
                    outcome = _smtp_outcome(refused.smtp_code, f"SMTP {refused.smtp_code}")
                    results.append(outcome)
                    if outcome[0] == "delayed":
                        break
    except _NoStartTLS:
        return [NO_STARTTLS] * len(bodies)
    except smtplib.SMTPAuthenticationError:
        return [("rejected", "SMTP authentication failed")] * len(bodies)
    except smtplib.SMTPNotSupportedError:
        return [("rejected", "SMTP authentication unavailable")] * len(bodies)
    except smtplib.SMTPResponseException as failed:
        held = _smtp_outcome(failed.smtp_code, f"SMTP {failed.smtp_code}")
        return results + [held] * (len(bodies) - len(results))
    except (smtplib.SMTPException, OSError) as error:
        return results + [unreachable(error)] * (len(bodies) - len(results))
    if len(results) < len(bodies):  # A 4xx held back the rest.
        results += [results[-1]] * (len(bodies) - len(results))
    return results
