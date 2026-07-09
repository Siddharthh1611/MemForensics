"""
MemForensics - Fileless Malware Detection Platform
FastAPI Main Application Entry Point
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from contextlib import asynccontextmanager
import logging
import os

from app.api import uploads, analysis, reports, health
from app.core.config import settings
from app.core.database import connect_db, disconnect_db

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan - startup and shutdown events."""
    logger.info("Starting MemForensics API server...")
    await connect_db()
    # Ensure upload directory exists
    os.makedirs(settings.UPLOAD_DIR, exist_ok=True)
    os.makedirs(settings.REPORT_DIR, exist_ok=True)
    logger.info(f"Upload directory: {settings.UPLOAD_DIR}")
    yield
    logger.info("Shutting down MemForensics API server...")
    await disconnect_db()


app = FastAPI(
    title="MemForensics API",
    description="Automated Memory Forensics Platform for Fileless Malware Detection",
    version="1.0.0",
    lifespan=lifespan
)

# Raise starlette's default 1 MB multipart limit to 20 GB
# This must be done BEFORE adding middleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.datastructures import Headers

app.state.max_upload_bytes = settings.MAX_UPLOAD_SIZE_MB * 1024 * 1024

# CORS middleware - allow frontend dev server
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register API routers
app.include_router(health.router, prefix="/api/v1", tags=["health"])
app.include_router(uploads.router, prefix="/api/v1", tags=["uploads"])
app.include_router(analysis.router, prefix="/api/v1", tags=["analysis"])
app.include_router(reports.router, prefix="/api/v1", tags=["reports"])

# Serve generated reports as static files
if os.path.exists(settings.REPORT_DIR):
    app.mount("/reports", StaticFiles(directory=settings.REPORT_DIR), name="reports")


@app.get("/")
async def root():
    return {
        "name": "MemForensics API",
        "version": "1.0.0",
        "status": "operational",
        "docs": "/docs"
    }
