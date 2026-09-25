import redis

from backend.app.core.config import settings


redis_client = redis.Redis.from_url(
    settings.redis_url,
    decode_responses=True,
)


def check_redis() -> bool:
    return redis_client.ping()