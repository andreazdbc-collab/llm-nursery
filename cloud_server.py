
import os
import hmac

from mcp.server.transport_security import TransportSecuritySettings
from starlette.responses import PlainTextResponse
from server import mcp

# Secrets and domain are configured privately on Railway.
TOKEN = os.environ["NURSERY_API_KEY"]
DOMAIN = os.environ["NURSERY_PUBLIC_HOST"].removeprefix(
    "https://"
).rstrip("/")

if not TOKEN or not DOMAIN:
    raise RuntimeError("Missing authentication settings")

if not os.environ.get("NURSERY_SAVES_DIR"):
    raise RuntimeError("Persistent storage is required")

mcp.settings.stateless_http = True
mcp.settings.json_response = True
mcp.settings.transport_security = TransportSecuritySettings(
    enable_dns_rebinding_protection=True,
    allowed_hosts=[DOMAIN, DOMAIN + ":*"],
    allowed_origins=["https://claude.ai"],
)

inner_app = mcp.streamable_http_app()

class RequireToken:
    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            headers = dict(scope.get("headers", []))
            supplied = headers.get(
                b"authorization", b""
            ).decode("latin1")

            if not hmac.compare_digest(
                supplied, "Bearer " + TOKEN
            ):
                response = PlainTextResponse(
                    "Unauthorized",
                    status_code=401,
                    headers={"WWW-Authenticate": "Bearer"},
                )
                await response(scope, receive, send)
                return

        await inner_app(scope, receive, send)

app = RequireToken()
