"""Host-side telemetry: processes, sockets, resources."""

from .host_event_builder import build_host_samples
from .process_collector import ProcessCollector
from .resource_collector import ResourceCollector
from .socket_collector import SocketCollector

__all__ = ["ProcessCollector", "SocketCollector", "ResourceCollector", "build_host_samples"]
