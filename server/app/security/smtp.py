import smtplib
import logging
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from typing import List, Dict, Optional
import httpx
from ..config import settings

logger = logging.getLogger(__name__)

# In-memory mailbox for automated tests and development without external credentials
TEST_MAILBOX: List[Dict[str, str]] = []

def get_latest_otp(to_email: str) -> Optional[str]:
    """Helper for dev/test to retrieve the latest OTP code sent to an email."""
    if settings.ENVIRONMENT != "test":
        return None
    norm = to_email.strip().lower()
    for msg in reversed(TEST_MAILBOX):
        if msg["to"].strip().lower() == norm:
            return msg["otp"]
    return None

def clear_test_mailbox():
    """Clears in-memory test mailbox."""
    TEST_MAILBOX.clear()

def _send_via_resend(to_email: str, subject: str, text_body: str, html_body: str) -> bool:
    """
    Sends email via Resend REST API over outbound HTTPS (port 443).
    Endpoint: POST https://api.resend.com/emails
    """
    url = "https://api.resend.com/emails"
    headers = {
        "Authorization": f"Bearer {settings.RESEND_API_KEY}",
        "Content-Type": "application/json"
    }
    from_email = settings.RESEND_FROM_EMAIL or "EnvShare <onboarding@resend.dev>"
    payload = {
        "from": from_email,
        "to": [to_email],
        "subject": subject,
        "html": html_body,
        "text": text_body
    }

    try:
        with httpx.Client(timeout=10.0) as client:
            resp = client.post(url, json=payload, headers=headers)

        if 200 <= resp.status_code < 300:
            logger.info(f"Successfully dispatched verification email via Resend HTTPS API to {to_email}")
            return True
        else:
            # Extract safe diagnostic information without leaking secret credentials or payload content
            error_detail = ""
            try:
                err_json = resp.json()
                err_name = err_json.get("name", "ResendError")
                err_msg = err_json.get("message", "")
                error_detail = f"[{err_name}: {err_msg}]" if err_msg else f"[{err_name}]"
            except Exception:
                error_detail = ""

            logger.error(
                f"Failed to dispatch email via Resend HTTPS API (HTTP {resp.status_code}) to {to_email} {error_detail}".strip()
            )
            return False
    except Exception as e:
        logger.error(f"Network exception communicating with Resend HTTPS API for {to_email}: {type(e).__name__}")
        return False

def _send_via_smtp(to_email: str, subject: str, text_body: str, html_body: str) -> bool:
    """
    Sends email via direct SMTP with STARTTLS (port 587).
    Used as local development fallback or custom SMTP setups.
    """
    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = subject
        msg["From"] = settings.SMTP_FROM or settings.SMTP_USERNAME
        msg["To"] = to_email

        msg.attach(MIMEText(text_body, "plain", "utf-8"))
        msg.attach(MIMEText(html_body, "html", "utf-8"))

        with smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT, timeout=10) as server:
            if settings.SMTP_TLS:
                server.starttls()
            server.login(settings.SMTP_USERNAME, settings.SMTP_PASSWORD)
            server.sendmail(msg["From"], [to_email], msg.as_string())

        logger.info(f"Successfully sent verification email via SMTP to {to_email}")
        return True
    except Exception as e:
        logger.error(f"Failed to dispatch verification email via SMTP to {to_email}: {type(e).__name__}")
        return False

def send_otp_email(to_email: str, otp_code: str) -> bool:
    """
    Dispatches a 6-digit verification code to the recipient.
    Priority:
      1. Resend HTTPS REST API (when RESEND_API_KEY is configured - required for Render Free outbound port 443).
      2. SMTP (when SMTP credentials are configured - for local development/custom SMTP).
      3. Mock TEST_MAILBOX (when neither is configured - for local dev & unit tests).
    """
    subject = f"Your EnvShare Verification Code: {otp_code}"

    text_body = f"""Hello,

Your verification code for EnvShare is:

  {otp_code}

This code will expire in {settings.OTP_EXPIRY_MINUTES} minutes.

If you did not request this code, you can safely ignore this email.

— The EnvShare Team
"""

    html_body = f"""<!DOCTYPE html>
<html>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; color: #1e293b; padding: 20px;">
  <div style="max-width: 480px; margin: 0 auto; border: 1px solid #e2e8f0; border-radius: 8px; padding: 24px; background: #ffffff;">
    <h2 style="color: #0f172a; margin-top: 0;">🔒 EnvShare Verification</h2>
    <p>Please use the following 6-digit verification code to log in to EnvShare:</p>
    <div style="margin: 24px 0; text-align: center;">
      <span style="font-size: 32px; font-weight: bold; letter-spacing: 6px; padding: 12px 24px; background: #f1f5f9; border-radius: 6px; display: inline-block; color: #0284c7;">{otp_code}</span>
    </div>
    <p style="font-size: 14px; color: #64748b;">This code expires in {settings.OTP_EXPIRY_MINUTES} minutes. If you did not request this verification, please disregard this email.</p>
  </div>
</body>
</html>"""

    # Plaintext OTP retention is permitted only for explicitly isolated tests.
    if settings.ENVIRONMENT == "test":
        TEST_MAILBOX.append({
            "to": to_email.strip().lower(),
            "otp": otp_code,
            "subject": subject
        })

    # 1. Primary: Resend HTTPS API (Outbound HTTPS port 443)
    if settings.RESEND_API_KEY and settings.RESEND_API_KEY.strip():
        return _send_via_resend(to_email, subject, text_body, html_body)

    # 2. Secondary: SMTP delivery (Local dev / custom SMTP)
    if settings.SMTP_HOST and settings.SMTP_USERNAME and settings.SMTP_PASSWORD:
        return _send_via_smtp(to_email, subject, text_body, html_body)

    # 3. Development / Test mock mailbox fallback
    logger.info(f"Mock Mailbox: Recorded OTP for recipient {to_email} in test mailbox.")
    return True

