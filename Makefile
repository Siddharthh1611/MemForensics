# MemForensics - Useful commands
# Usage: make <target>

.PHONY: up down build logs worker-logs worker-status redis-check mongo-check restart-worker debug

# Start everything
up:
	docker-compose up -d

# Start with fresh build
build:
	docker-compose up --build -d

# Stop everything
down:
	docker-compose down

# ── Debugging "Waiting for Worker" ───────────────────────────────────────────

# Check if worker is running and connected to Redis
worker-status:
	@echo "=== Worker Container Status ==="
	docker ps --filter name=memforensics-worker --format "table {{.Names}}\t{{.Status}}"
	@echo ""
	@echo "=== Worker Celery Status ==="
	docker exec memforensics-worker celery -A app.core.celery_app.celery_app inspect active 2>/dev/null || \
	    echo "Worker not reachable — check: make worker-logs"

# Stream worker logs
worker-logs:
	docker logs -f memforensics-worker

# Stream all logs
logs:
	docker-compose logs -f

# Check Redis is accepting connections
redis-check:
	@echo "=== Redis Ping ==="
	docker exec memforensics-redis redis-cli ping
	@echo "=== Queued Tasks ==="
	docker exec memforensics-redis redis-cli llen celery
	docker exec memforensics-redis redis-cli llen analysis

# Check MongoDB
mongo-check:
	docker exec memforensics-mongo mongosh --eval \
	    'db.getSiblingDB("memforensics").analyses.countDocuments({})' --quiet

# Restart only the worker (fastest fix for "waiting for worker")
restart-worker:
	docker-compose restart worker
	@echo "Waiting 5s for worker to come up..."
	@sleep 5
	@make worker-status

# Full debug dump — run this when something is broken
debug:
	@echo "======= CONTAINER STATUS ======="
	docker ps -a --filter name=memforensics
	@echo ""
	@echo "======= REDIS ======="
	docker exec memforensics-redis redis-cli ping 2>/dev/null || echo "Redis DOWN"
	docker exec memforensics-redis redis-cli llen analysis 2>/dev/null || true
	@echo ""
	@echo "======= WORKER LAST 50 LINES ======="
	docker logs --tail=50 memforensics-worker 2>/dev/null || echo "Worker container not found"
	@echo ""
	@echo "======= BACKEND LAST 20 LINES ======="
	docker logs --tail=20 memforensics-api 2>/dev/null || echo "Backend container not found"

# Nuke everything including volumes and start fresh
clean:
	docker-compose down -v
	docker-compose up --build -d
