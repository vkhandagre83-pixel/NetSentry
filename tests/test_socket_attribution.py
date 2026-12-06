"""Socket → PID table, including the Windows UDP source-port fallback."""

from __future__ import annotations

from collections import namedtuple

from netsentry.correlation.correlation_engine import SocketTable

Addr = namedtuple("Addr", "ip port")
Conn = namedtuple("Conn", "pid laddr raddr type")


def _proto(conn) -> str:
    return "TCP" if conn.type == "tcp" else "UDP"


def test_udp_socket_without_remote_is_attributed_by_source_port() -> None:
    """Windows reports connected UDP sockets without a raddr; source port must match."""
    table = SocketTable()
    table.rebuild(
        [Conn(pid=4242, laddr=Addr("192.168.56.1", 51000), raddr=(), type="udp")],
        proto_resolver=_proto,
    )
    pid, _name = table.lookup(
        "192.168.56.1", 51000, "192.168.56.255", 9998, "UDP", allow_listen_fallback=False
    )
    assert pid == 4242


def test_tcp_socket_without_remote_is_not_attributed_outbound() -> None:
    """A TCP listener must never claim an outbound connection to the same port."""
    table = SocketTable()
    table.rebuild(
        [Conn(pid=1111, laddr=Addr("192.168.56.1", 4444), raddr=(), type="tcp")],
        proto_resolver=_proto,
    )
    pid, _name = table.lookup(
        "192.168.56.1", 51000, "203.0.113.9", 4444, "TCP", allow_listen_fallback=False
    )
    assert pid is None


def test_inbound_udp_does_not_use_the_source_port_fallback() -> None:
    """The fallback is outbound-only: an inbound source port is the remote host's."""
    table = SocketTable()
    table.rebuild(
        [Conn(pid=2222, laddr=Addr("192.168.56.1", 5353), raddr=(), type="udp")],
        proto_resolver=_proto,
    )
    pid, _name = table.lookup(
        "203.0.113.9", 5353, "192.168.56.1", 40000, "UDP", allow_listen_fallback=True
    )
    assert pid is None
