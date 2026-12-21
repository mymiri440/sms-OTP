"""Django settings.

Every deployment-specific value comes from the environment. In development the
variables are read from ``.env`` (never committed); real environment variables
always take precedence over the file.
"""
from datetime import timedelta
from pathlib import Path

import environ

from .validation import validate_otp_settings, validate_security_settings

BASE_DIR = Path(__file__).resolve().parent.parent

env = environ.Env()
environ.Env.read_env(BASE_DIR / ".env")

# --------------------------------------------------------------------------
# Core
# --------------------------------------------------------------------------
DEBUG = env.bool("DEBUG", default=False)  # safe default: off
SECRET_KEY = env("SECRET_KEY")  # no default: missing => ImproperlyConfigured
ALLOWED_HOSTS = env.list("ALLOWED_HOSTS", default=[])

# --------------------------------------------------------------------------
# OTP configuration (see README for the meaning of each value)
# --------------------------------------------------------------------------
OTP_HASH_SECRET = env("OTP_HASH_SECRET")  # dedicated HMAC key, no default
OTP_HASH_KEY_VERSION = env.int("OTP_HASH_KEY_VERSION", default=1)
OTP_LENGTH = env.int("OTP_LENGTH", default=6)
OTP_EXPIRATION_SECONDS = env.int("OTP_EXPIRATION_SECONDS", default=120)
OTP_RESEND_COOLDOWN_SECONDS = env.int("OTP_RESEND_COOLDOWN_SECONDS", default=60)
OTP_MAX_ATTEMPTS = env.int("OTP_MAX_ATTEMPTS", default=5)
OTP_MAX_REQUESTS_PER_HOUR = env.int("OTP_MAX_REQUESTS_PER_HOUR", default=5)

# --------------------------------------------------------------------------
# SMS provider
# --------------------------------------------------------------------------
SMS_PROVIDER = env("SMS_PROVIDER", default="console").lower()
SMS_API_URL = env("SMS_API_URL", default="")
SMS_API_KEY = env("SMS_API_KEY", default="")
SMS_SENDER = env("SMS_SENDER", default="")
SMS_TIMEOUT = env.float("SMS_TIMEOUT", default=10.0)

# --------------------------------------------------------------------------
# Fail fast on unsafe configuration
# --------------------------------------------------------------------------
validate_security_settings(
    debug=DEBUG,
    secret_key=SECRET_KEY,
    otp_hash_secret=OTP_HASH_SECRET,
    allowed_hosts=ALLOWED_HOSTS,
    sms_provider=SMS_PROVIDER,
    sms_api_url=SMS_API_URL,
    sms_api_key=SMS_API_KEY,
)
validate_otp_settings(
    length=OTP_LENGTH,
    expiration_seconds=OTP_EXPIRATION_SECONDS,
    resend_cooldown_seconds=OTP_RESEND_COOLDOWN_SECONDS,
    max_attempts=OTP_MAX_ATTEMPTS,
    max_requests_per_hour=OTP_MAX_REQUESTS_PER_HOUR,
    key_version=OTP_HASH_KEY_VERSION,
)

# --------------------------------------------------------------------------
# Applications / middleware
# --------------------------------------------------------------------------
INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "rest_framework",
    "rest_framework_simplejwt.token_blacklist",
    "accounts",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "config.urls"
WSGI_APPLICATION = "config.wsgi.application"
ASGI_APPLICATION = "config.asgi.application"

# Only needed by the built-in admin; the project ships no templates of its own.
TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

# --------------------------------------------------------------------------
# Database: SQLite by default, any DATABASE_URL (e.g. postgres://...) otherwise.
# ATOMIC_REQUESTS is deliberately NOT enabled: failed-attempt counters and
# challenge state changes must persist even when a request ends in an error.
# --------------------------------------------------------------------------
_database_url = env("DATABASE_URL", default="")
if _database_url:
    DATABASES = {"default": env.db_url_config(_database_url)}
else:
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.sqlite3",
            "NAME": BASE_DIR / "db.sqlite3",
        }
    }
if DATABASES["default"]["ENGINE"].endswith("sqlite3"):
    # IMMEDIATE takes the write lock when a transaction begins, so concurrent
    # writers queue up instead of failing while upgrading a read lock.
    DATABASES["default"].setdefault("OPTIONS", {}).update(
        {"transaction_mode": "IMMEDIATE", "timeout": 20}
    )

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# --------------------------------------------------------------------------
# Cache (used by DRF throttling). LocMemCache is per-process: fine for
# development, NOT sufficient in production. Set CACHE_URL to a shared cache,
# e.g. rediscache://127.0.0.1:6379/1
# --------------------------------------------------------------------------
_cache_url = env("CACHE_URL", default="")
CACHES = {
    "default": (
        env.cache_url_config(_cache_url)
        if _cache_url
        else {
            "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
            "LOCATION": "otp-throttle",
        }
    )
}

# --------------------------------------------------------------------------
# Authentication
# --------------------------------------------------------------------------
AUTH_USER_MODEL = "accounts.User"

# Only relevant to superusers created for the admin site; regular users have
# unusable passwords and cannot log in with one.
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator"},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

# --------------------------------------------------------------------------
# Django REST Framework
# --------------------------------------------------------------------------
# Number of reverse proxies *you operate* in front of the app. 0 means
# X-Forwarded-For is ignored and REMOTE_ADDR is used (safe default).
TRUSTED_PROXY_COUNT = env.int("TRUSTED_PROXY_COUNT", default=0)

REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": [
        "rest_framework_simplejwt.authentication.JWTAuthentication",
    ],
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
    # JSON only: no browsable API (that would be a UI).
    "DEFAULT_RENDERER_CLASSES": ["rest_framework.renderers.JSONRenderer"],
    "DEFAULT_PARSER_CLASSES": ["rest_framework.parsers.JSONParser"],
    "TEST_REQUEST_DEFAULT_FORMAT": "json",
    "EXCEPTION_HANDLER": "accounts.exception_handler.api_exception_handler",
    "NUM_PROXIES": TRUSTED_PROXY_COUNT,
    "DEFAULT_THROTTLE_RATES": {
        "otp_request_ip": env("OTP_REQUEST_IP_THROTTLE_RATE", default="20/hour"),
        "otp_verify_ip": env("OTP_VERIFY_IP_THROTTLE_RATE", default="60/hour"),
        "otp_verify_phone": env("OTP_VERIFY_PHONE_THROTTLE_RATE", default="20/hour"),
    },
}

SIMPLE_JWT = {
    "ACCESS_TOKEN_LIFETIME": timedelta(
        minutes=env.int("JWT_ACCESS_LIFETIME_MINUTES", default=15)
    ),
    "REFRESH_TOKEN_LIFETIME": timedelta(
        days=env.int("JWT_REFRESH_LIFETIME_DAYS", default=7)
    ),
    # Each refresh issues a new refresh token and blacklists the old one, so a
    # stolen refresh token stops working as soon as the legitimate client
    # refreshes.
    "ROTATE_REFRESH_TOKENS": True,
    "BLACKLIST_AFTER_ROTATION": True,
    "UPDATE_LAST_LOGIN": False,
    "AUTH_HEADER_TYPES": ("Bearer",),
}

# --------------------------------------------------------------------------
# Internationalisation / static
# --------------------------------------------------------------------------
LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True
STATIC_URL = "static/"

# --------------------------------------------------------------------------
# Production hardening (active when DEBUG is off)
# --------------------------------------------------------------------------
if not DEBUG:
    SESSION_COOKIE_SECURE = True
    CSRF_COOKIE_SECURE = True
    SECURE_SSL_REDIRECT = env.bool("SECURE_SSL_REDIRECT", default=False)
    SECURE_HSTS_SECONDS = env.int("SECURE_HSTS_SECONDS", default=0)

# --------------------------------------------------------------------------
# Logging: never log OTPs, secrets or full phone numbers.
# --------------------------------------------------------------------------
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "plain": {"format": "%(asctime)s %(levelname)s %(name)s: %(message)s"}
    },
    "handlers": {"console": {"class": "logging.StreamHandler", "formatter": "plain"}},
    "loggers": {"accounts": {"handlers": ["console"], "level": "INFO"}},
}
