from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("deceptionfield", "0017_indexwindow_missing_event"), migrations.swappable_dependency(settings.AUTH_USER_MODEL)]
    operations = [
        migrations.CreateModel(name="WorkspacePreference", fields=[
            ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
            ("workspace", models.CharField(max_length=16)), ("site", models.CharField(max_length=63, blank=True)),
            ("user", models.OneToOneField(on_delete=models.CASCADE, to=settings.AUTH_USER_MODEL)),
        ])]
