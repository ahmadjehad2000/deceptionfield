from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):
    dependencies = [("deceptionfield", "0009_lineage_index")]
    operations = [
        migrations.AddField(
            model_name="observation",
            name="transport_revision",
            field=models.ForeignKey(to="deceptionfield.revision", null=True, db_index=False,
                                    related_name="+", on_delete=django.db.models.deletion.PROTECT),
        )
    ]
