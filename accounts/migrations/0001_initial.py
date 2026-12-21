import uuid

import django.utils.timezone
from django.db import migrations, models

import accounts.managers


class Migration(migrations.Migration):

    initial = True

    dependencies = [
        ("auth", "0012_alter_user_first_name_max_length"),
    ]

    operations = [
        migrations.CreateModel(
            name="User",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("password", models.CharField(max_length=128, verbose_name="password")),
                ("last_login", models.DateTimeField(blank=True, null=True, verbose_name="last login")),
                ("is_superuser", models.BooleanField(default=False, help_text="Designates that this user has all permissions without explicitly assigning them.", verbose_name="superuser status")),
                ("phone", models.CharField(max_length=16, unique=True)),
                ("is_active", models.BooleanField(default=True)),
                ("is_staff", models.BooleanField(default=False)),
                ("date_joined", models.DateTimeField(default=django.utils.timezone.now)),
                ("phone_verified_at", models.DateTimeField(blank=True, null=True)),
                ("groups", models.ManyToManyField(blank=True, help_text="The groups this user belongs to. A user will get all permissions granted to each of their groups.", related_name="user_set", related_query_name="user", to="auth.group", verbose_name="groups")),
                ("user_permissions", models.ManyToManyField(blank=True, help_text="Specific permissions for this user.", related_name="user_set", related_query_name="user", to="auth.permission", verbose_name="user permissions")),
            ],
            options={
                "abstract": False,
            },
            managers=[
                ("objects", accounts.managers.UserManager()),
            ],
        ),
        migrations.CreateModel(
            name="OTPChallenge",
            fields=[
                ("id", models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ("phone", models.CharField(max_length=16)),
                ("otp_hash", models.CharField(max_length=64)),
                ("key_version", models.PositiveSmallIntegerField()),
                ("status", models.CharField(choices=[("pending_delivery", "Pending delivery"), ("active", "Active"), ("consumed", "Consumed"), ("expired", "Expired"), ("failed", "Failed"), ("invalidated", "Invalidated"), ("suppressed", "Suppressed")], default="pending_delivery", max_length=20)),
                ("attempts", models.PositiveSmallIntegerField(default=0)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("expires_at", models.DateTimeField()),
                ("sent_at", models.DateTimeField(blank=True, null=True)),
                ("consumed_at", models.DateTimeField(blank=True, null=True)),
                ("requested_ip", models.GenericIPAddressField(blank=True, null=True)),
                ("provider_message_id", models.CharField(blank=True, max_length=128)),
            ],
        ),
        migrations.AddConstraint(
            model_name="user",
            constraint=models.CheckConstraint(
                condition=models.Q(("is_active", False), ("phone_verified_at__isnull", False), _connector="OR"),
                name="active_user_requires_verified_phone",
            ),
        ),
        migrations.AddConstraint(
            model_name="user",
            constraint=models.CheckConstraint(
                condition=models.Q(("phone__regex", r"^\+[1-9][0-9]{7,14}$")),
                name="user_phone_is_e164",
            ),
        ),
        migrations.AddIndex(
            model_name="otpchallenge",
            index=models.Index(fields=["phone", "created_at"], name="otp_phone_created_idx"),
        ),
        migrations.AddIndex(
            model_name="otpchallenge",
            index=models.Index(fields=["status", "expires_at"], name="otp_status_expires_idx"),
        ),
        migrations.AddConstraint(
            model_name="otpchallenge",
            constraint=models.UniqueConstraint(
                condition=models.Q(("status__in", ["pending_delivery", "active"])),
                fields=("phone",),
                name="uniq_open_otp_challenge_per_phone",
            ),
        ),
    ]
