from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import Enum
from typing import Any

from sandbox.manager.execution_evidence import (
    ExecutionEvidence,
)


class SandboxStatus(str, Enum):
    CREATED = "created"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    DESTROYED = "destroyed"


@dataclass
class SandboxResult:
    sandbox_id: str
    status: SandboxStatus
    exit_code: int | None = None
    result: dict[str, Any] | None = None
    error: str | None = None
    execution_evidence: ExecutionEvidence | None = None


class SandboxLifecycle(ABC):

    @abstractmethod
    def create(
        self,
        sample_path: str,
    ) -> str:
        ...

    @abstractmethod
    def start(
        self,
        sandbox_id: str,
    ) -> None:
        ...

    @abstractmethod
    def execute(
        self,
        sandbox_id: str,
    ) -> SandboxResult:
        ...

    @abstractmethod
    def stop(
        self,
        sandbox_id: str,
    ) -> None:
        ...

    @abstractmethod
    def destroy(
        self,
        sandbox_id: str,
    ) -> None:
        ...