import smtplib
import logging
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from typing import List, Dict, Optional
from ..config import settings

logger = logging.getLogger(__name__)

# In-memory mailbox for automated tests and development without SMTP credentials
TEST_MAILBOX: List[Dict[str, str]] = []

def get_latest_otp(to_email: str) -> Optional[str]:
    """Helper for dev/test to retrieve the latest OTP code sent to an email."""
    norm = to_email.strip().lower()
    for msg in reversed(TEST_MAILBOX):
        if msg["to"].strip().lower() == norm:
            return msg["otp"]
    return None

def clear_test_mailbox():
    """Clears in-memory test mailbox."""
    TEST_MAILBOX.clear()

def send_otp_email(to_email: str, otp_code: str) -> bool:
    """
    Dispatches a 6-digit verification code to the recipient.
    Uses Google SMTP when credentials are configured; otherwise records in TEST_MAILBOX.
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

    # Record in test mailbox
    TEST_MAILBOX.append({
        "to": to_email.strip().lower(),
        "otp": otp_code,
        "subject": subject
    })

    # If SMTP is not configured, return success via test mailbox (dev / test mode)
    if not settings.SMTP_HOST or not settings.SMTP_USERNAME or not settings.SMTP_PASSWORD:
        logger.info(f"Mock SMTP: Recorded OTP for recipient {to_email} in test mailbox.")
        return True

    # Real SMTP delivery via Google SMTP / TLS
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

        logger.info(f"Successfully sent verification email to {to_email}")
        return True
    except Exception as e:
        logger.error(f"Failed to dispatch verification email to {to_email}: {str(e)}")
        # Don't crash; let caller decide error handling
        return False
