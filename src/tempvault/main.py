"""TempVault — self-destructing encrypted secret sharing.

Share text or files with auto-expiring links.
No accounts, no cloud, no persistence beyond expiry.
"""

import os
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, Request, Form, UploadFile, HTTPException
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import db, crypto

app = FastAPI(title="TempVault", version="0.1.0")

BASE_DIR = Path(__file__).parent.parent.parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")


@app.on_event("startup")
async def startup():
    await db.init_db()


# ── helpers ──────────────────────────────────────────────────────────────

def _generate_id(length: int = 8) -> str:
    return secrets.token_urlsafe(length)[:length]


def _parse_expiry(value: str) -> str | None:
    """Parse expiry value into ISO datetime string or None."""
    if not value or value == "0":
        return None
    now = time.time()
    try:
        minutes = int(value)
    except ValueError:
        return None
    if minutes <= 0:
        return None
    dt = datetime.fromtimestamp(now + minutes * 60, tz=timezone.utc)
    return dt.isoformat()


def _format_expiry(expires_at: str | None, max_views: int | None) -> str:
    """Human-readable expiry description."""
    parts = []
    if expires_at:
        try:
            dt = datetime.fromisoformat(expires_at)
            now = datetime.now(timezone.utc)
            remaining = dt - now
            if remaining.total_seconds() <= 0:
                return "Expired"
            mins = int(remaining.total_seconds() / 60)
            if mins < 60:
                parts.append(f"{mins}m")
            elif mins < 1440:
                parts.append(f"{mins // 60}h")
            else:
                parts.append(f"{mins // 1440}d")
        except (ValueError, TypeError):
            parts.append("Timed")
    if max_views:
        parts.append(f"{max_views} views")
    return ", ".join(parts) if parts else "Never"


# ── routes ────────────────────────────────────────────────────────────────


@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    return templates.TemplateResponse(request, "index.html", {"request": request})


@app.post("/vault", response_class=HTMLResponse)
async def create_secret(
    request: Request,
    content: str = Form(default=""),
    file: UploadFile | None = None,
    expiry: str = Form(default="60"),
    max_views: str = Form(default="1"),
):
    secret_id = _generate_id()
    expires_at = _parse_expiry(expiry)
    views = int(max_views) if max_views and max_views != "0" else None

    dbconn = await db.get_db()
    try:
        if file and file.filename:
            # File upload
            file_bytes = await file.read()
            file_size = len(file_bytes)
            encrypted = crypto.encrypt(file_bytes)
            await dbconn.execute(
                """INSERT INTO secrets (id, content, content_type, file_name, file_size,
                   expires_at, max_views)
                   VALUES (?, ?, 'file', ?, ?, ?, ?)""",
                (secret_id, encrypted, file.filename, file_size, expires_at, views),
            )
        else:
            # Text content
            if not content.strip():
                return HTMLResponse(
                    '<div class="text-red-400 text-sm mt-2">Enter text or upload a file.</div>',
                    status_code=200,
                    headers={"HX-Retarget": "#form-error", "HX-Reswap": "innerHTML"},
                )
            encrypted = crypto.encrypt(content.encode())
            await dbconn.execute(
                """INSERT INTO secrets (id, content, content_type, expires_at, max_views)
                   VALUES (?, ?, 'text', ?, ?)""",
                (secret_id, encrypted, expires_at, views),
            )
        await dbconn.commit()
    finally:
        await dbconn.close()

    # Return the share link component
    link = f"{request.base_url}vault/{secret_id}"
    exp_label = _format_expiry(expires_at, views)
    return HTMLResponse(f"""\
<div id="result" class="bg-gray-800 border border-gray-700 rounded-2xl p-5 text-center space-y-3">
    <div class="text-green-400 text-sm font-semibold">✓ Secret vaulted</div>
    <div class="text-gray-400 text-xs">Expires: {exp_label}</div>
    <div class="bg-gray-900 rounded-xl p-3 flex items-center gap-2">
        <input id="share-link" type="text" value="{link}" readonly
               class="flex-1 min-w-0 bg-transparent text-gray-200 text-sm outline-none border-none" />
        <button onclick="navigator.clipboard.writeText(document.getElementById('share-link').value);this.textContent='Copied!';setTimeout(()=>this.textContent='Copy',1500)"
                class="shrink-0 px-3 py-1.5 bg-indigo-600 hover:bg-indigo-500 text-white text-xs rounded-lg transition-colors">
            Copy
        </button>
    </div>
    <button hx-get="/" hx-target="body" hx-swap="outerHTML"
            class="text-indigo-400 hover:text-indigo-300 text-sm transition-colors">
        ← Create another
    </button>
</div>""")


@app.get("/vault/{secret_id}", response_class=HTMLResponse)
async def view_secret(request: Request, secret_id: str):
    dbconn = await db.get_db()
    try:
        row = await dbconn.execute(
            "SELECT * FROM secrets WHERE id = ?", (secret_id,)
        )
        secret = await row.fetchone()
        if not secret:
            return templates.TemplateResponse(
                request,
                "view.html",
                {"request": request, "secret_id": secret_id, "status": "gone"},
            )

        # Check expiry
        expires_at = secret["expires_at"]
        if expires_at:
            try:
                exp_dt = datetime.fromisoformat(expires_at)
                if datetime.now(timezone.utc) >= exp_dt:
                    await dbconn.execute("DELETE FROM secrets WHERE id = ?", (secret_id,))
                    await dbconn.commit()
                    return templates.TemplateResponse(
                        request,
                        "view.html",
                        {"request": request, "secret_id": secret_id, "status": "expired"},
                    )
            except (ValueError, TypeError):
                pass

        # Check max views
        max_views = secret["max_views"]
        current_views = secret["view_count"]
        if max_views and current_views >= max_views:
            await dbconn.execute("DELETE FROM secrets WHERE id = ?", (secret_id,))
            await dbconn.commit()
            return templates.TemplateResponse(
                request,
                "view.html",
                {"request": request, "secret_id": secret_id, "status": "maxed"},
            )

        # Increment view count
        new_count = current_views + 1
        await dbconn.execute(
            "UPDATE secrets SET view_count = ? WHERE id = ?", (new_count, secret_id)
        )
        await dbconn.commit()

        # Decrypt
        try:
            plain = crypto.decrypt(secret["content"])
        except Exception:
            return templates.TemplateResponse(
                request,
                "view.html",
                {"request": request, "secret_id": secret_id, "status": "error"},
            )

        content_type = secret["content_type"]
        file_name = secret["file_name"] if "file_name" in secret.keys() else None
        file_size = secret["file_size"] if "file_size" in secret.keys() else None

        # If this view reaches max, delete after rendering
        should_burn = max_views and new_count >= max_views
        if should_burn:
            await dbconn.execute("DELETE FROM secrets WHERE id = ?", (secret_id,))
            await dbconn.commit()

        return templates.TemplateResponse(
            request,
            "view.html",
            {
                "request": request,
                "secret_id": secret_id,
                "status": "ok",
                "content": plain.decode() if content_type == "text" else None,
                "content_type": content_type,
                "file_name": file_name,
                "file_size": file_size,
                "burned": should_burn,
                "views_left": (max_views - new_count) if max_views else None,
                "expires_at": expires_at,
            },
        )
    finally:
        await dbconn.close()


@app.get("/vault/{secret_id}/raw")
async def raw_secret(secret_id: str):
    """Serve raw file content for downloads."""
    dbconn = await db.get_db()
    try:
        row = await dbconn.execute(
            "SELECT * FROM secrets WHERE id = ?", (secret_id,)
        )
        secret = await row.fetchone()
        if not secret:
            raise HTTPException(status_code=404)

        expires_at = secret["expires_at"]
        if expires_at:
            try:
                exp_dt = datetime.fromisoformat(expires_at)
                if datetime.now(timezone.utc) >= exp_dt:
                    await dbconn.execute("DELETE FROM secrets WHERE id = ?", (secret_id,))
                    await dbconn.commit()
                    raise HTTPException(status_code=410)
            except (ValueError, TypeError):
                pass

        max_views = secret["max_views"]
        current_views = secret["view_count"]
        if max_views and current_views >= max_views:
            raise HTTPException(status_code=410)

        plain = crypto.decrypt(secret["content"])
        return PlainTextResponse(
            plain,
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": f'attachment; filename="{secret["file_name"] or "secret"}"'
            },
        )
    finally:
        await dbconn.close()
