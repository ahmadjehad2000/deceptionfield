"""migrate, after bringing a database created before 0.2.2 to the current object names."""
from django.core.management.commands.migrate import Command as Migrate
from django.db import connections

from deceptionfield.adoption import adopt


class Command(Migrate):
    def handle(self, *args, **options):
        renamed = adopt(connections[options["database"]])
        if renamed and options["verbosity"] >= 1:
            self.stdout.write(f"Renamed {renamed} database objects from releases before 0.2.2.")
        return super().handle(*args, **options)
