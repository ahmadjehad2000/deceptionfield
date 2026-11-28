from django.core.management.base import BaseCommand, CommandError

from deceptionfield.jira import sync_one
from deceptionfield.models import JiraCase


class Command(BaseCommand):
    help = "Process one already authorized Jira request and report its state."

    def add_arguments(self, parser):
        parser.add_argument("finding_id", type=int)

    def handle(self, finding_id, **options):
        sync_one(finding_id)
        link = JiraCase.objects.filter(pk=finding_id).first()
        if link is None:
            raise CommandError("No site-authorized Jira request for this finding.")
        self.stdout.write(f"RF-{finding_id} {link.state} {link.issue_key}".strip())
        if link.state in ("blocked", "uncertain", "conflict"):
            raise CommandError(link.reason)
