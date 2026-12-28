"""
ShadowHunter — Evidence Connector Exceptions
=============================================
Defines standard exception classes for the Unified Evidence Ingestion Framework.
Provides clear differentiation between format errors, schema violations,
resource exhaustion, security rejections, and authorization failures.
"""


class ConnectorException(Exception):
    """Base exception for all evidence connector and ingestion failures."""
    def __init__(self, message: str, details: dict = None):
        super().__init__(message)
        self.message = message
        self.details = details or {}

    def to_dict(self) -> dict:
        return {
            'error_type': self.__class__.__name__,
            'message': self.message,
            'details': self.details,
        }


class InvalidInputError(ConnectorException):
    """Raised when the raw connector input is malformed, unreadable, or missing."""
    pass


class UnsupportedFormatError(ConnectorException):
    """Raised when an unrecognized or unsupported data format is provided to a connector."""
    pass


class ResourceLimitExceededError(ConnectorException):
    """Raised when file size, payload byte length, or record count exceeds configured limits."""
    pass


class ParsingFailureError(ConnectorException):
    """Raised when parsing fails due to syntax corruption, truncation, or decode errors."""
    pass


class SchemaValidationError(ConnectorException):
    """Raised when an evidence record fails required field validation or constraints."""
    pass


class SecurityViolationError(ConnectorException):
    """Raised when a security control detects SSRF, path traversal, or dangerous inputs."""
    pass


class AuthorizationError(ConnectorException):
    """Raised when a user lacks permission to ingest evidence into a specified scan target."""
    pass

