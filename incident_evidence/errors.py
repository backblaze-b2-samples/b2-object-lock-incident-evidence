"""Error types with distinct exit codes, so callers can tell failures apart.

Messages are short, actionable and never contain credentials, signed URLs or
raw request headers.
"""
import botocore.exceptions


class EvidenceError(Exception):
    exit_code = 1
    label = "error"


class ConfigError(EvidenceError):
    """Missing or invalid configuration or arguments."""
    exit_code = 2
    label = "configuration"


class PrerequisiteError(EvidenceError):
    """Something the owner must set up first (Object Lock bucket, log bucket)."""
    exit_code = 3
    label = "prerequisite"


class AccessError(EvidenceError):
    """B2 refused the request (credentials, capabilities, or Object Lock)."""
    exit_code = 4
    label = "access"


class NetworkError(EvidenceError):
    """B2 could not be reached or the connection broke."""
    exit_code = 5
    label = "network"


class IntegrityError(EvidenceError):
    """Data read back does not match the sealed manifest."""
    exit_code = 6
    label = "integrity"


class NotFoundError(EvidenceError):
    """The incident, object or version does not exist."""
    exit_code = 7
    label = "not found"


class SafetyRefusal(EvidenceError):
    """The CLI refused an unsafe request (governance bypass, unconfirmed compliance mode)."""
    exit_code = 8
    label = "refused"


def error_code(exc):
    """The S3 error code of a botocore ClientError, or None."""
    if isinstance(exc, botocore.exceptions.ClientError):
        return exc.response.get("Error", {}).get("Code")
    return None


def http_status(exc):
    if isinstance(exc, botocore.exceptions.ClientError):
        return exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
    return None


def translate(exc, action):
    """Map a botocore exception to an EvidenceError naming what was being done."""
    if isinstance(exc, EvidenceError):
        return exc
    if isinstance(exc, botocore.exceptions.NoCredentialsError):
        return ConfigError("%s: no B2 credentials found; set B2_APPLICATION_KEY_ID and "
                           "B2_APPLICATION_KEY" % action)
    if isinstance(exc, (botocore.exceptions.EndpointConnectionError,
                        botocore.exceptions.ConnectionClosedError,
                        botocore.exceptions.ReadTimeoutError,
                        botocore.exceptions.ConnectTimeoutError)):
        return NetworkError("%s: could not reach B2 (%s); check the network and B2_REGION, "
                            "then rerun" % (action, type(exc).__name__))
    code = error_code(exc)
    if code in ("InvalidAccessKeyId", "SignatureDoesNotMatch", "ExpiredToken",
                "InvalidToken", "Unauthorized"):
        return AccessError("%s: B2 rejected the credentials (%s); check the application key "
                           "and that it has not expired" % (action, code))
    if code in ("AccessDenied", "Forbidden", "403"):
        return AccessError("%s: B2 denied the request (AccessDenied); the key may lack a "
                           "capability, or Object Lock protects the version" % action)
    if code in ("NoSuchBucket",):
        return PrerequisiteError("%s: the bucket does not exist or the key cannot see it; "
                                 "check B2_BUCKET_NAME / B2_LOG_BUCKET_NAME" % action)
    if code in ("NoSuchKey", "NoSuchVersion", "404", "NotFound"):
        return NotFoundError("%s: not found" % action)
    if code:
        return EvidenceError("%s: B2 returned %s" % (action, code))
    return EvidenceError("%s: %s" % (action, type(exc).__name__))
