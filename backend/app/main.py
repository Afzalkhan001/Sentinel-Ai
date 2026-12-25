import os
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from .config import settings
from .db import SessionLocal, init_db
from .models_db import RegisteredModel
from .routers import attacks, models, redteam, runs, scans

STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")


def _seed_default_model() -> None:
    db = SessionLocal()
    try:
        existing = db.query(RegisteredModel).filter(RegisteredModel.is_default.is_(True)).first()
        if existing:
            return
        db.add(
            RegisteredModel(
                name="Default (Groq free tier)",
                provider=settings.default_provider,
                model_name=settings.default_model_name,
                base_url=settings.groq_base_url,
                key_last4=settings.groq_api_key[-4:] if settings.groq_api_key else None,
                is_default=True,
            )
        )
        db.commit()
    finally:
        db.close()


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    _seed_default_model()
    yield


app = FastAPI(title="Sentinel AI", version="0.1.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[settings.frontend_origin],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(models.router)
app.include_router(attacks.router)
app.include_router(runs.router)
app.include_router(redteam.router)
app.include_router(scans.router)


@app.get("/api/health", tags=["health"])
def health():
    return {"status": "ok", "default_key_set": bool(settings.groq_api_key)}


# ---- Serve the built React app (production single-container) ----
def _static_file(static_dir: str, full_path: str) -> str:
    """Return the requested file, or index.html if it isn't a file inside static_dir.

    The path comes straight from the URL, so "../" segments (plain or %-encoded) and
    absolute paths must not reach files outside the built frontend.
    """
    root = os.path.realpath(static_dir)
    index = os.path.join(root, "index.html")
    try:
        candidate = os.path.realpath(os.path.join(root, full_path))
        inside = os.path.commonpath([root, candidate]) == root
    except (OSError, ValueError):  # null bytes, or another drive on Windows
        return index
    return candidate if inside and os.path.isfile(candidate) else index


def mount_spa(app: FastAPI, static_dir: str) -> None:
    app.mount("/assets", StaticFiles(directory=os.path.join(static_dir, "assets")), name="assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    def spa(full_path: str):
        # API/docs routes are registered earlier and take precedence; this only
        # catches front-end paths. Serve real files, else index.html (SPA routing).
        return FileResponse(_static_file(static_dir, full_path))


# In dev this dir doesn't exist and the Vite server + /api proxy are used instead.
if os.path.isdir(STATIC_DIR):
    mount_spa(app, STATIC_DIR)
