"""
Application Configuration - Reads from environment variables with defaults.
All paths and secrets should be set via environment variables in production.
"""

from pydantic_settings import BaseSettings
from typing import Optional
import os


class Settings(BaseSettings):
    # Application
    APP_NAME: str = "MemForensics"
    DEBUG: bool = False
    SECRET_KEY: str = "change-me-in-production"

    # MongoDB
    MONGO_URI: str = "mongodb://mongodb:27017"
    MONGO_DB: str = "memforensics"

    # Redis / Celery
    REDIS_URL: str = "redis://redis:6379/0"
    CELERY_BROKER_URL: str = "redis://redis:6379/0"
    CELERY_RESULT_BACKEND: str = "redis://redis:6379/0"

    # File Storage
    UPLOAD_DIR: str = "/app/uploads"
    REPORT_DIR: str = "/app/reports"
    MAX_UPLOAD_SIZE_MB: int = 20480  # 20 GB max RAM dump (covers 16 GB RAM + system files)

    # Volatility Paths
    VOL2_PATH: str = "vol2"
    VOL3_PATH: str = "vol3"
    PYTHON2_PATH: str = "python2"
    PYTHON3_PATH: str = "/opt/vol3env/bin/python3"

    # Analysis Timeouts (seconds)
    PLUGIN_TIMEOUT: int = 300        # 5 min per plugin
    ANALYSIS_TIMEOUT: int = 3600     # 1 hour total

    # Detection Thresholds
    SUSPICION_THRESHOLD: int = 7

    # Scoring Weights
    SCORE_ENCODED_POWERSHELL: int = 3
    SCORE_MALFIND_HIT: int = 5
    SCORE_SUSPICIOUS_NETWORK: int = 4
    SCORE_ABNORMAL_PARENT: int = 3
    SCORE_HOLLOWING: int = 5
    SCORE_SUSPICIOUS_DLL: int = 2
    SCORE_PRIVILEGE_ESCALATION: int = 4

    class Config:
        env_file = ".env"
        case_sensitive = True


settings = Settings()
