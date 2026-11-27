import asyncio
from collections import deque
from hashlib import sha256
from hmac import compare_digest
from time import monotonic
import re

from starlette.responses import JSONResponse

from backend.app.core.config import settings


class CloudHTTP:
    def __init__(self, app):
        self.app = app
        self.upload_active = False
        self.requests = deque()

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and settings.profile != "cloud" and scope["method"] == "POST" and re.fullmatch(
            r"/api/v1/analyses/[^/]+/external/?", scope["path"]
        ):
            await JSONResponse({"detail": "External analysis is unavailable."}, 503)(scope, receive, send)
            return
        if (
            settings.profile != "cloud" or scope["type"] != "http"
            or not scope["path"].startswith("/api/v1/")
            or scope["method"] == "OPTIONS"
        ):
            await self.app(scope, receive, send)
            return

        original_send = send

        async def send(message):
            if message["type"] == "http.response.start":
                headers = [(name, value) for name, value in message.get("headers", []) if name != b"cache-control"]
                message = {**message, "headers": headers + [
                    (b"cache-control", b"private, no-store"), (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"), (b"referrer-policy", b"no-referrer"),
                ]}
            await original_send(message)

        headers = dict(scope["headers"])
        private = settings.cloud_upload_mode == "private"
        credential = (settings.private_upload_token if private else settings.cloud_access_token).get_secret_value()
        expected = b"Bearer " + credential.encode()
        if not credential or not compare_digest(headers.get(b"authorization", b""), expected):
            reason = "Private workspace access required." if private else "Demo access required."
            await JSONResponse({"detail": reason}, 401)(scope, receive, send)
            return

        workspace = headers.get(b"x-workspace-access", b"")
        if not re.fullmatch(rb"[a-f0-9]{64}", workspace):
            await JSONResponse({"detail": "Workspace access required."}, 401)(scope, receive, send)
            return
        now = monotonic()
        while self.requests and self.requests[0] <= now - 60:
            self.requests.popleft()
        if len(self.requests) >= settings.cloud_requests_per_minute:
            await JSONResponse({"detail": "Workspace request limit reached."}, 429,
                               headers={"Retry-After": "60"})(scope, receive, send)
            return
        self.requests.append(now)
        scope = {**scope, "workspace_digest": sha256(workspace).hexdigest()}

        uploads_file = scope["path"].rstrip("/") == "/api/v1/samples/upload" or re.fullmatch(
            r"/api/v1/analyses/[^/]+/external/?", scope["path"]
        )
        if scope["method"] != "POST" or not uploads_file:
            await self.app(scope, receive, send)
            return

        if self.upload_active:
            await JSONResponse({"detail": "Another upload is in progress."}, 429)(scope, receive, send)
            return

        self.upload_active = True
        try:
            await self._upload(scope, receive, send, headers)
        finally:
            self.upload_active = False

    async def _upload(self, scope, receive, send, headers):
        budget = settings.max_upload_bytes + 64 * 1024
        try:
            length = int(headers.get(b"content-length", b"0"))
            if length < 0:
                raise ValueError
        except ValueError:
            await JSONResponse({"detail": "Invalid Content-Length."}, 400)(scope, receive, send)
            return
        if length > budget:
            await JSONResponse({"detail": "Upload body exceeds its limit."}, 413)(scope, receive, send)
            return

        body = bytearray()
        try:
            async with asyncio.timeout(20):
                while True:
                    message = await receive()
                    if message["type"] == "http.disconnect":
                        return
                    chunk = message.get("body", b"")
                    if len(body) + len(chunk) > budget:
                        await JSONResponse({"detail": "Upload body exceeds its limit."}, 413)(
                            scope, receive, send
                        )
                        return
                    body.extend(chunk)
                    if not message.get("more_body"):
                        break
        except TimeoutError:
            await JSONResponse({"detail": "Upload timed out."}, 408)(scope, receive, send)
            return

        first_read = True

        async def buffered_receive():
            nonlocal first_read
            if first_read:
                first_read = False
                data = bytes(body)
                body.clear()
                return {"type": "http.request", "body": data, "more_body": False}
            return await receive()

        await self.app(scope, buffered_receive, send)
