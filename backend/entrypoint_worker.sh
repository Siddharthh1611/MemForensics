#!/bin/bash
# ─── Worker Entrypoint ────────────────────────────────────────────────────────
# Waits for Redis and MongoDB to be reachable before starting Celery.
# This prevents the "waiting for worker" issue caused by race conditions.

set -e

REDIS_HOST="${REDIS_HOST:-redis}"
REDIS_PORT="${REDIS_PORT:-6379}"
MONGO_HOST="${MONGO_HOST:-mongodb}"
MONGO_PORT="${MONGO_PORT:-27017}"

echo "[entrypoint] Waiting for Redis at ${REDIS_HOST}:${REDIS_PORT}..."
until python3 -c "
import redis, sys
try:
    r = redis.Redis(host='${REDIS_HOST}', port=${REDIS_PORT}, socket_connect_timeout=2)
    r.ping()
    print('[entrypoint] Redis is up')
except Exception as e:
    print(f'[entrypoint] Redis not ready: {e}')
    sys.exit(1)
"; do
    echo "[entrypoint] Retrying Redis in 3s..."
    sleep 3
done

echo "[entrypoint] Waiting for MongoDB at ${MONGO_HOST}:${MONGO_PORT}..."
until python3 -c "
import pymongo, sys
try:
    c = pymongo.MongoClient('mongodb://${MONGO_HOST}:${MONGO_PORT}', serverSelectionTimeoutMS=2000)
    c.server_info()
    print('[entrypoint] MongoDB is up')
except Exception as e:
    print(f'[entrypoint] MongoDB not ready: {e}')
    sys.exit(1)
"; do
    echo "[entrypoint] Retrying MongoDB in 3s..."
    sleep 3
done

echo "[entrypoint] All dependencies ready. Starting Celery worker..."

exec celery -A app.core.celery_app.celery_app worker \
    --loglevel=info \
    --queues=celery,analysis \
    --concurrency=2 \
    --without-gossip \
    --without-mingle \
    --without-heartbeat \
    -Ofair
