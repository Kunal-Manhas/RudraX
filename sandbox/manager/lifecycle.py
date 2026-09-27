from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import Enum
from typing import Any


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


class SandboxLifecycle(ABC):
    """
    Generic lifecycle contract for an isolated analysis sandbox.

    Implementations may use Docker, a VM, CAPE, KVM/libvirt,
    or another isolated execution backend.
    """

    @abstractmethod
    def create(self, sample_path: str) -> str:
        """Create an isolated sandbox for a sample."""

    @abstractmethod
    def start(self, sandbox_id: str) -> None:
        """Start the sandbox."""

    @abstractmethod
    def execute(self, sandbox_id: str) -> SandboxResult:
        """Execute the sample and collect results."""

    @abstractmethod
    def stop(self, sandbox_id: str) -> None:
        """Stop a running sandbox."""

    @abstractmethod
    def destroy(self, sandbox_id: str) -> None:
        """Destroy the sandbox and clean up resources."""