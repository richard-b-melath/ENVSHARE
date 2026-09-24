import logging
from unittest.mock import patch, MagicMock
import httpx
import pytest

from app.config import settings
from app.security.smtp import (
    send_otp_email,
    get_latest_otp,
    clear_test_mailbox,
    TEST_MAILBOX
)

@pytest.fixture(autouse=True)
def clean_mailbox():
    clear_test_mailbox()
    yield
    clear_test_mailbox()

def test_resend_success_flow(caplog):
    """Verifies correct endpoint, header, payload and success return when RESEND_API_KEY is configured."""
    mock_response = MagicMock(spec=httpx.Response)
    mock_response.status_code = 200
    mock_response.is_success = True
    mock_response.json.return_value = {"id": "email_12345"}

    with patch.object(settings, "RESEND_API_KEY", "re_test_key_abc123"), \
         patch.object(settings, "RESEND_FROM_EMAIL", "EnvShare <onboarding@resend.dev>"), \
         patch("httpx.Client.post", return_value=mock_response) as mock_post, \
         caplog.at_level(logging.INFO):

        success = send_otp_email("user@example.com", "123456")

        assert success is True
        mock_post.assert_called_once()
        call_args, call_kwargs = mock_post.call_args

        # 1. Endpoint
        assert call_args[0] == "https://api.resend.com/emails"

        # 2. Authorization Header
        headers = call_kwargs.get("headers", {})
        assert headers.get("Authorization") == "Bearer re_test_key_abc123"
        assert headers.get("Content-Type") == "application/json"

        # 3. Payload
        payload = call_kwargs.get("json", {})
        assert payload.get("from") == "EnvShare <onboarding@resend.dev>"
        assert payload.get("to") == ["user@example.com"]
        assert "123456" in payload.get("subject", "")
        assert "123456" in payload.get("html", "")
        assert "123456" in payload.get("text", "")

        # 4. In-memory mailbox recorded
        assert get_latest_otp("user@example.com") == "123456"

        # 5. Verify no API key leaked in logs
        for record in caplog.records:
            assert "re_test_key_abc123" not in record.getMessage()

def test_resend_failure_response_handling(caplog):
    """Verifies non-2xx error responses from Resend are safely handled without leaking secrets or OTP."""
    mock_response = MagicMock(spec=httpx.Response)
    mock_response.status_code = 403
    mock_response.is_success = False
    mock_response.json.return_value = {
        "statusCode": 403,
        "message": "Domain not verified",
        "name": "validation_error"
    }

    with patch.object(settings, "RESEND_API_KEY", "re_secret_api_key_xyz"), \
         patch.object(settings, "RESEND_FROM_EMAIL", "EnvShare <onboarding@resend.dev>"), \
         patch("httpx.Client.post", return_value=mock_response), \
         caplog.at_level(logging.DEBUG):

        success = send_otp_email("victim@example.com", "987654")

        # Controlled failure returned
        assert success is False

        # Verify logs do not leak the API key or raw OTP/email body
        for record in caplog.records:
            msg = record.getMessage()
            assert "re_secret_api_key_xyz" not in msg
            assert "987654" not in msg

def test_resend_network_exception_handling(caplog):
    """Verifies network exceptions during Resend API call are captured safely."""
    with patch.object(settings, "RESEND_API_KEY", "re_secret_key_abc"), \
         patch("httpx.Client.post", side_effect=httpx.ConnectError("Connection refused")), \
         caplog.at_level(logging.DEBUG):

        success = send_otp_email("user2@example.com", "555666")

        assert success is False
        for record in caplog.records:
            msg = record.getMessage()
            assert "re_secret_key_abc" not in msg
            assert "555666" not in msg

def test_fallback_to_smtp_when_no_resend_key():
    """Verifies fallback to SMTP when RESEND_API_KEY is not configured."""
    with patch.object(settings, "RESEND_API_KEY", None), \
         patch.object(settings, "SMTP_HOST", "smtp.gmail.com"), \
         patch.object(settings, "SMTP_USERNAME", "test@gmail.com"), \
         patch.object(settings, "SMTP_PASSWORD", "app-pass"), \
         patch("smtplib.SMTP") as mock_smtp:

        instance = MagicMock()
        mock_smtp.return_value.__enter__.return_value = instance

        success = send_otp_email("user@example.com", "112233")
        assert success is True
        mock_smtp.assert_called_once_with("smtp.gmail.com", 587, timeout=10)
        instance.sendmail.assert_called_once()

def test_mock_mailbox_when_neither_resend_nor_smtp_configured():
    """Verifies dev/test mock mailbox when no external delivery credentials exist."""
    with patch.object(settings, "RESEND_API_KEY", None), \
         patch.object(settings, "SMTP_HOST", None), \
         patch.object(settings, "SMTP_USERNAME", None), \
         patch.object(settings, "SMTP_PASSWORD", None):

        success = send_otp_email("dev@example.com", "778899")
        assert success is True
        assert get_latest_otp("dev@example.com") == "778899"
