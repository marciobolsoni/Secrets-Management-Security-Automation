"""
AWS Secrets Manager Rotation Lambda — 4-Step Rotation Handler
DVA-C02 Portfolio Project 04

Required steps per AWS documentation:
  1. createSecret  — Create a new version of the secret (AWSPENDING staging label)
  2. setSecret     — Apply the new secret to the resource (e.g., ALTER USER in RDS)
  3. testSecret    — Test that the new secret works (connect with AWSPENDING)
  4. finishSecret  — Promote AWSPENDING to AWSCURRENT

Reference: https://docs.aws.amazon.com/secretsmanager/latest/userguide/rotating-secrets-lambda-function-overview.html

This implementation rotates PostgreSQL RDS passwords.
Adapt set_secret() and test_secret() for other resources (MySQL, API keys, etc.)
"""

import json
import logging
import os
import secrets
import string

import boto3
import psycopg2
from botocore.exceptions import ClientError

# ──────────────────────────────────────────────
# Logging
# ──────────────────────────────────────────────
logger = logging.getLogger()
logger.setLevel(logging.INFO)

# ──────────────────────────────────────────────
# AWS Clients (module-level for Lambda reuse)
# ──────────────────────────────────────────────
secretsmanager = boto3.client("secretsmanager")

ENVIRONMENT = os.environ.get("ENVIRONMENT", "dev")
PASSWORD_LENGTH = 32
ALLOWED_CHARS = string.ascii_letters + string.digits + "!#$%&*+-.:<=>?^_~"


# ──────────────────────────────────────────────
# Helper: generate a strong random password
# ──────────────────────────────────────────────
def generate_strong_password(length: int = PASSWORD_LENGTH) -> str:
    """
    Generate a cryptographically secure random password.
    Uses secrets module (not random) — suitable for security-sensitive use.
    Ensures at least one char from each character class.
    """
    # Ensure at least 1 of each required type
    password_chars = [
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.digits),
        secrets.choice("!#$%&*"),
    ]
    # Fill the rest randomly
    password_chars += [secrets.choice(ALLOWED_CHARS) for _ in range(length - 4)]
    # Shuffle to avoid predictable positions
    secrets.SystemRandom().shuffle(password_chars)
    return "".join(password_chars)


# ──────────────────────────────────────────────
# Helper: get secret value by staging label
# ──────────────────────────────────────────────
def get_secret_by_stage(secret_arn: str, token: str, stage: str) -> dict:
    """
    Retrieve the secret value for a specific staging label.
    stage should be 'AWSCURRENT' or 'AWSPENDING'.
    """
    response = secretsmanager.get_secret_value(
        SecretId=secret_arn,
        VersionId=token,
        VersionStage=stage,
    )
    return json.loads(response["SecretString"])


# ──────────────────────────────────────────────
# Step 1: createSecret
# ──────────────────────────────────────────────
def create_secret(secret_arn: str, token: str) -> None:
    """
    Step 1 — Create a new secret version with AWSPENDING staging label.

    If a version with this token already has AWSPENDING, skip (idempotent).
    This step does NOT change the resource — only creates the new credentials.
    """
    logger.info("[createSecret] Starting for secret %s, token %s", secret_arn, token)

    # Check if AWSPENDING already exists for this token (idempotency)
    try:
        existing = secretsmanager.get_secret_value(
            SecretId=secret_arn,
            VersionId=token,
            VersionStage="AWSPENDING",
        )
        logger.info("[createSecret] AWSPENDING already exists for this token — skipping")
        return
    except secretsmanager.exceptions.ResourceNotFoundException:
        pass  # Expected — continue to create

    # Retrieve the CURRENT secret to preserve metadata fields
    current_secret = json.loads(
        secretsmanager.get_secret_value(
            SecretId=secret_arn,
            VersionStage="AWSCURRENT",
        )["SecretString"]
    )

    # Generate new password
    new_password = generate_strong_password(PASSWORD_LENGTH)

    # Build new secret preserving all existing fields
    new_secret = {**current_secret, "password": new_password}

    # Store the new version with AWSPENDING staging label
    secretsmanager.put_secret_value(
        SecretId=secret_arn,
        ClientRequestToken=token,
        SecretString=json.dumps(new_secret),
        VersionStages=["AWSPENDING"],
    )

    logger.info("[createSecret] Successfully created AWSPENDING version")


# ──────────────────────────────────────────────
# Step 2: setSecret
# ──────────────────────────────────────────────
def set_secret(secret_arn: str, token: str) -> None:
    """
    Step 2 — Apply the AWSPENDING secret to the actual resource.

    For RDS PostgreSQL: execute ALTER USER to change the password.
    The current credentials are used to authenticate for the change.
    """
    logger.info("[setSecret] Starting for secret %s", secret_arn)

    # Get the current (working) credentials to authenticate
    current = get_secret_by_stage(secret_arn, token, "AWSCURRENT")

    # Get the new (pending) credentials to apply
    pending = get_secret_by_stage(secret_arn, token, "AWSPENDING")

    # If the passwords are already the same, skip (idempotent)
    if current.get("password") == pending.get("password"):
        logger.info("[setSecret] AWSCURRENT and AWSPENDING passwords match — already applied")
        return

    host = pending["host"]
    port = int(pending.get("port", 5432))
    username = pending["username"]
    new_password = pending["password"]
    dbname = pending.get("dbname", "postgres")

    logger.info("[setSecret] Connecting to %s:%d as %s", host, port, current["username"])

    # Connect using CURRENT credentials and apply new password
    try:
        conn = psycopg2.connect(
            host=host,
            port=port,
            user=current["username"],
            password=current["password"],
            database=dbname,
            connect_timeout=10,
            sslmode="require",
        )
        conn.autocommit = True

        with conn.cursor() as cur:
            # Parameterised query — username cannot be parameterised in psycopg2
            # so we validate it against a whitelist pattern
            if not username.replace("_", "").isalnum():
                raise ValueError(f"Invalid username format: {username}")

            # Use format string for identifier (safe after validation above)
            cur.execute(
                f"ALTER USER {username} WITH PASSWORD %s",  # noqa: S608
                (new_password,),
            )
            logger.info("[setSecret] Password changed successfully in RDS for user %s", username)

        conn.close()

    except psycopg2.OperationalError as e:
        logger.exception("[setSecret] Failed to connect to database: %s", e)
        raise


# ──────────────────────────────────────────────
# Step 3: testSecret
# ──────────────────────────────────────────────
def test_secret(secret_arn: str, token: str) -> None:
    """
    Step 3 — Test that the AWSPENDING credentials actually work.

    If this step fails, Secrets Manager will not promote to AWSCURRENT.
    This is the safety net — if we can't connect with new creds, rotation fails here.
    """
    logger.info("[testSecret] Starting for secret %s", secret_arn)

    pending = get_secret_by_stage(secret_arn, token, "AWSPENDING")

    host = pending["host"]
    port = int(pending.get("port", 5432))
    username = pending["username"]
    password = pending["password"]
    dbname = pending.get("dbname", "postgres")

    logger.info("[testSecret] Testing connection with AWSPENDING credentials to %s", host)

    try:
        conn = psycopg2.connect(
            host=host,
            port=port,
            user=username,
            password=password,
            database=dbname,
            connect_timeout=10,
            sslmode="require",
        )

        with conn.cursor() as cur:
            cur.execute("SELECT 1")
            result = cur.fetchone()
            if result != (1,):
                raise RuntimeError("Database connectivity test returned unexpected result")

        conn.close()
        logger.info("[testSecret] AWSPENDING credentials are valid — connection successful")

    except psycopg2.OperationalError as e:
        logger.exception("[testSecret] Connection test FAILED with AWSPENDING credentials: %s", e)
        raise RuntimeError(
            f"New credentials failed connectivity test — rotation will be aborted: {e}"
        ) from e


# ──────────────────────────────────────────────
# Step 4: finishSecret
# ──────────────────────────────────────────────
def finish_secret(secret_arn: str, token: str) -> None:
    """
    Step 4 — Promote AWSPENDING to AWSCURRENT.

    This is the final step. After this:
      - AWSPENDING → AWSCURRENT (applications now use new password)
      - AWSCURRENT → AWSPREVIOUS (kept for 1 hour for emergency rollback)
      - Old AWSPREVIOUS is deleted
    """
    logger.info("[finishSecret] Starting for secret %s", secret_arn)

    # Retrieve current metadata to find the old AWSCURRENT version ID
    metadata = secretsmanager.describe_secret(SecretId=secret_arn)
    current_version_id = None

    for version_id, labels in (metadata.get("VersionIdsToStages") or {}).items():
        if "AWSCURRENT" in labels:
            if version_id == token:
                logger.info("[finishSecret] Version %s is already AWSCURRENT — skipping", token)
                return
            current_version_id = version_id
            break

    # Promote AWSPENDING (token) to AWSCURRENT
    secretsmanager.update_secret_version_stage(
        SecretId=secret_arn,
        VersionStage="AWSCURRENT",
        MoveToVersionId=token,
        RemoveFromVersionId=current_version_id,
    )

    logger.info(
        "[finishSecret] Rotation complete — version %s is now AWSCURRENT (was %s)",
        token,
        current_version_id,
    )


# ──────────────────────────────────────────────
# Lambda Entry Point
# ──────────────────────────────────────────────
def lambda_handler(event: dict, context) -> None:
    """
    AWS Secrets Manager Rotation Lambda Handler.

    Secrets Manager calls this function with the following event:
    {
        "SecretId": "arn:aws:secretsmanager:...",
        "ClientRequestToken": "uuid-version-token",
        "Step": "createSecret" | "setSecret" | "testSecret" | "finishSecret"
    }

    The function must handle each Step independently and idempotently.
    """
    secret_arn = event["SecretId"]
    token = event["ClientRequestToken"]
    step = event["Step"]

    logger.info("Rotation invoked: SecretId=%s, Step=%s, Token=%s", secret_arn, step, token)

    # Verify the secret exists and rotation is enabled
    metadata = secretsmanager.describe_secret(SecretId=secret_arn)

    if not metadata.get("RotationEnabled"):
        raise ValueError(f"Secret {secret_arn} does not have rotation enabled")

    if token not in (metadata.get("VersionIdsToStages") or {}):
        raise ValueError(
            f"Secret version {token} has no stage for secret {secret_arn} — "
            "this is not a valid rotation token"
        )

    # Route to the correct step handler
    step_handlers = {
        "createSecret": create_secret,
        "setSecret": set_secret,
        "testSecret": test_secret,
        "finishSecret": finish_secret,
    }

    handler = step_handlers.get(step)
    if handler is None:
        raise ValueError(f"Invalid rotation step: '{step}'. Must be one of: {list(step_handlers)}")

    handler(secret_arn, token)
    logger.info("Rotation step '%s' completed successfully", step)
