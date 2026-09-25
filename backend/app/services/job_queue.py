from backend.app.core.redis import redis_client

ANALYSIS_QUEUE = "analysis_jobs"


def enqueue_analysis(analysis_id: str) -> None:
    redis_client.rpush(ANALYSIS_QUEUE, analysis_id)


def dequeue_analysis() -> str | None:
    return redis_client.lpop(ANALYSIS_QUEUE)