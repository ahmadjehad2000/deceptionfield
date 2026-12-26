"""What the second admin reads: the fields a request changes, before and after."""
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("deceptionfield", "0065_password_index")]

    operations = [
        # A default in the database too: 0.2.5-hotfix, put back on this database, does not know the column.
        migrations.AddField(model_name="approval", name="changes",
                            field=models.JSONField(default=list, db_default=models.Value([], models.JSONField()))),
    ]
