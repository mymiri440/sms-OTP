from datetime import timedelta

from django.core.management.base import BaseCommand
from django.utils import timezone

from accounts.models import OPEN_OTP_STATUSES, OTPChallenge, OTPStatus


class Command(BaseCommand):
    help = (
        "Expire stale open OTP challenges (e.g. left PENDING by a crash) and "
        "delete old challenge rows. Run periodically (cron / scheduler)."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            "--retention-days",
            type=int,
            default=7,
            help="Delete challenges older than this many days (default: 7).",
        )

    def handle(self, *args, **options):
        now = timezone.now()
        expired = OTPChallenge.objects.filter(
            status__in=OPEN_OTP_STATUSES, expires_at__lte=now
        ).update(status=OTPStatus.EXPIRED)
        cutoff = now - timedelta(days=options["retention_days"])
        deleted, _ = OTPChallenge.objects.filter(created_at__lt=cutoff).delete()
        self.stdout.write(f"Expired {expired} stale challenge(s); deleted {deleted}.")
