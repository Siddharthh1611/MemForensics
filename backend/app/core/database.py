"""
MongoDB Async Database Connection using Motor (async MongoDB driver).
Provides connection management and collection accessors.
"""

import motor.motor_asyncio
from app.core.config import settings
import logging

logger = logging.getLogger(__name__)

# Global Motor client instance
client: motor.motor_asyncio.AsyncIOMotorClient = None
db: motor.motor_asyncio.AsyncIOMotorDatabase = None


async def connect_db():
    """Initialize the MongoDB connection."""
    global client, db
    logger.info(f"Connecting to MongoDB at {settings.MONGO_URI}")
    client = motor.motor_asyncio.AsyncIOMotorClient(settings.MONGO_URI)
    db = client[settings.MONGO_DB]

    # Create indexes for performance
    await db.analyses.create_index("task_id", unique=True)
    await db.analyses.create_index("status")
    await db.analyses.create_index("created_at")
    await db.uploads.create_index("file_id", unique=True)

    logger.info("MongoDB connected and indexes created.")


async def disconnect_db():
    """Close the MongoDB connection."""
    global client
    if client:
        client.close()
        logger.info("MongoDB disconnected.")


def get_db() -> motor.motor_asyncio.AsyncIOMotorDatabase:
    """Return the active database instance."""
    return db


def get_collection(name: str) -> motor.motor_asyncio.AsyncIOMotorCollection:
    """Return a named collection from the active database."""
    return db[name]
