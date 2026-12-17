"""What "the SSO session ended" looks like, and how long it has left. Imported by the hooks: keep it light."""

from __future__ import annotations

import datetime as dt
import re

ENDING_SOON_MIN = 30

# Actual AWS CLI / botocore / aws-sdk-go-v2 messages when the SSO session has ended.
_SSO_MESSAGES = (
    r"Error when retrieving token from sso|The SSO session associated with this profile has expired"
    r"|UnauthorizedSSOToken|Token has expired and refresh failed|refresh cached SSO token failed"
    r"|InvalidGrantException|SSO session.{0,40}(has expired|is invalid)|Error loading SSO Token")
EXPIRED_RE = re.compile(_SSO_MESSAGES + r"|ExpiredToken")
# With combined output the generic "ExpiredToken" is not accepted (it shows up in legitimate data, e.g. CloudTrail).
STRICT_EXPIRED_RE = re.compile(_SSO_MESSAGES)


def minutes_left(last_login: object, session_hours: object) -> int | None:
    """Estimated minutes until the portal session ends (0 when the estimate is over); None if it cannot be estimated."""
    try:
        elapsed = dt.datetime.now(dt.UTC) - dt.datetime.fromisoformat(last_login)  # type: ignore[arg-type]
        left = dt.timedelta(hours=float(session_hours)) - elapsed  # type: ignore[arg-type]
    except (TypeError, ValueError, OverflowError):
        return None
    return max(int(left.total_seconds() // 60), 0)
