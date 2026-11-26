ANALYSIS_QUEUE = "analysis_jobs"


def enqueue_analysis(analysis_id: str) -> None:
    from backend.app.core.redis import redis_client

    redis_client.rpush(ANALYSIS_QUEUE, analysis_id)


def dequeue_analysis() -> str | None:
    from backend.app.core.redis import redis_client

    return redis_client.lpop(ANALYSIS_QUEUE)