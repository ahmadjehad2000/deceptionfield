from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("deceptionfield", "0016_shift_operations")]
    operations = [migrations.AddField(model_name="indexwindow", name="missing_event", field=models.UUIDField(null=True))]
