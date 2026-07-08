"""TempVault database setup — ephemeral encrypted secrets."""

import aiosqlite
from pathlib import Path

DB_PATH = Path(__file__).parent.parent / "tempvault.db"


async def get_db():
    db = await aiosqlite.connect(str(DB_PATH))
    db.row_factory = aiosqlite.Row
    return db


async def init_db():
    db = await get_db()
    try:
        await db.executescript("""
            CREATE TABLE IF NOT EXISTS secrets (
                id TEXT PRIMARY KEY,
                content BLOB NOT NULL,        -- encrypted content
                content_type TEXT DEFAULT 'text',
                file_name TEXT,
                file_size INTEGER,
                expires_at TEXT,              -- NULL = never expires by time
                max_views INTEGER,            -- NULL = unlimited
                view_count INTEGER DEFAULT 0,
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                burn_after_read INTEGER DEFAULT 1  -- 1 = delete after max views hit
            );

            CREATE INDEX IF NOT EXISTS idx_secrets_expires ON secrets(expires_at);
        """)
        await db.commit()
    finally:
        await db.close()
