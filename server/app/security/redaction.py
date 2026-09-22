import re
import logging
from typing import Set, Any

REDACTED_HEADERS: Set[str] = {
    "authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-secret-key"
}

def redact_string(text: str) -> str:
    if not isinstance(text, str):
        return text
    redacted = text
    # Redact private keys completely
    redacted = re.sub(
        r'-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----',
        '[REDACTED_SECRET]',
        redacted
    )
    # Redact JWT access tokens
    redacted = re.sub(r'eyJ[a-zA-Z0-9_\-]{10,}\.eyJ[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]{10,}', '[REDACTED_TOKEN]', redacted)
    # Redact Bearer headers
    redacted = re.sub(r'(?i)(bearer\s+)[a-zA-Z0-9_\-\.]{10,}', r'\g<1>[REDACTED_SECRET]', redacted)
    # Redact OTPs in logs (e.g. otp=123456 or "otp": "123456")
    redacted = re.sub(r'(?i)(otp["\']?\s*[:=]\s*["\']?)\d{6}', r'\g<1>[REDACTED_OTP]', redacted)
    # Redact API keys & secrets
    redacted = re.sub(r'(?i)(api[_\-]?key["\']?\s*[:=]\s*["\']?)[a-zA-Z0-9_\-]{8,}', r'\g<1>[REDACTED_SECRET]', redacted)
    redacted = re.sub(r'(?i)(secret["\']?\s*[:=]\s*["\']?)[a-zA-Z0-9_\-]{8,}', r'\g<1>[REDACTED_SECRET]', redacted)
    redacted = re.sub(r'(?i)(password["\']?\s*[:=]\s*["\']?)[^\s"\'&]{4,}', r'\g<1>[REDACTED_SECRET]', redacted)
    redacted = re.sub(r'(?i)(sk_live_[a-zA-Z0-9]{15,})', '[REDACTED_SECRET]', redacted)
    return redacted

def redact_arg(arg: Any) -> Any:
    """Recursively redacts sensitive strings within log arguments while preserving non-string types (int, float, bool)."""
    if isinstance(arg, str):
        return redact_string(arg)
    elif isinstance(arg, dict):
        return {k: redact_arg(v) for k, v in arg.items()}
    elif isinstance(arg, tuple):
        return tuple(redact_arg(x) for x in arg)
    elif isinstance(arg, list):
        return [redact_arg(x) for x in arg]
    return arg

class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_string(record.msg)
        if record.args:
            if isinstance(record.args, dict):
                record.args = {k: redact_arg(v) for k, v in record.args.items()}
            elif isinstance(record.args, tuple):
                record.args = tuple(redact_arg(a) for a in record.args)
            elif isinstance(record.args, list):
                record.args = [redact_arg(a) for a in record.args]
        return True

def setup_secure_logging():
    root_logger = logging.getLogger()
    redactor = RedactingFilter()
    root_logger.addFilter(redactor)
    for handler in root_logger.handlers:
        handler.addFilter(redactor)
    logging.getLogger("uvicorn").addFilter(redactor)
    logging.getLogger("uvicorn.access").addFilter(redactor)
    logging.getLogger("uvicorn.error").addFilter(redactor)
