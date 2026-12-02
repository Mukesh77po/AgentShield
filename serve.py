"""Serve the AgentShield API (and the built frontend) on one port."""
import os
import sys
from pathlib import Path

# Make sure the project root is on the path
sys.path.insert(0, str(Path(__file__).parent))

from backend.main import app

if __name__ == "__main__":
    import uvicorn

    host = os.getenv("HOST", "127.0.0.1")
    port = int(os.getenv("PORT", "8000"))
    reload = os.getenv("RELOAD", "1").lower() not in {"0", "false", "no"}

    uvicorn.run(
        "backend.main:app",
        host=host,
        port=port,
        reload=reload,
        reload_dirs=(
            [str(Path(__file__).parent / "backend"), str(Path(__file__).parent / "frontend")]
            if reload
            else None
        ),
    )
