"""Login for the order service: a signed token on every request."""
import os

from framework import Refused, signed_token

PUBLIC_KEY = os.environ["TOKEN_PUBLIC_KEY"]


def current_user(request):
    """Return the claims of the caller. A missing, forged, or expired token is refused."""
    token = request.headers.get("Authorization", "").removeprefix("Bearer ")
    claims = signed_token.verify(token, PUBLIC_KEY, algorithms=["ES256"], require=["exp", "sub"])
    if not claims:
        raise Refused(401)
    return claims


def require_role(claims, role):
    if role not in claims.get("roles", ()):
        raise Refused(403)
