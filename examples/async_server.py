from __future__ import annotations

import argparse
import asyncio
import sys
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import cast

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from arqp import ARQPConnection, PacketType, Priority, SecurityMode
from arqp.constants import MAX_PACKET_SIZE
from arqp.security import CLIENT_TO_SERVER, SERVER_TO_CLIENT
from arqp.transport.base import Address, Transport


class QueuedDatagramTransport(Transport):
    def __init__(self, udp: asyncio.DatagramTransport, peer: Address) -> None:
        self.udp = udp
        self.peer = peer
        self.incoming: deque[tuple[bytes, Address]] = deque()

    def push(self, data: bytes) -> None:
        self.incoming.append((data, self.peer))

    def send(self, data: bytes, addr: Address) -> None:
        self.udp.sendto(data, addr)

    def recv(self, max_size: int = MAX_PACKET_SIZE) -> tuple[bytes, Address]:
        if not self.incoming:
            raise TimeoutError()
        data, addr = self.incoming.popleft()
        return data[:max_size], addr

    def close(self) -> None:
        return


@dataclass(slots=True)
class ClientState:
    transport: QueuedDatagramTransport
    connection: ARQPConnection


@dataclass(frozen=True, slots=True)
class ServerConfig:
    host: str
    port: int
    security: str
    fec_profile: str
    congestion_control: bool
    batch_size: int
    allow_insecure_remote: bool


class AsyncARQPServer(asyncio.DatagramProtocol):
    def __init__(self, config: ServerConfig) -> None:
        self.config = config
        self.udp: asyncio.DatagramTransport | None = None
        self.clients: dict[Address, ClientState] = {}

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.udp = cast(asyncio.DatagramTransport, transport)
        print(
            f"ARQP async server listening on {self.config.host}:{self.config.port} "
            f"security={self.config.security} fec_profile={self.config.fec_profile}"
        )

    def datagram_received(self, data: bytes, addr: tuple[str | int | bytes | object, ...]) -> None:
        if len(addr) < 2 or self.udp is None:
            return
        peer = (str(addr[0]), int(addr[1]))
        state = self._client_state(peer)
        state.transport.push(data)
        for packet, packet_addr in state.connection.recv_many(self.config.batch_size):
            recovered = packet.seq in state.connection.recovered_data_seqs
            print(
                f"client={packet_addr} type={packet.packet_type.name} seq={packet.seq} "
                f"priority={packet.priority.name} recovered={recovered}"
            )
            state.connection.flush_debug_logs()
            if packet.packet_type == PacketType.DATA and packet.payload:
                self._send_echo(state, packet.payload, packet.priority)

    def error_received(self, exc: Exception) -> None:
        print(f"async-server-error {exc}")

    def _client_state(self, peer: Address) -> ClientState:
        existing = self.clients.get(peer)
        if existing is not None:
            return existing
        if self.udp is None:
            raise RuntimeError("server transport is not ready")
        queued = QueuedDatagramTransport(self.udp, peer)
        conn = ARQPConnection(
            queued,
            peer=peer,
            security_mode=SecurityMode.parse(self.config.security),
            tx_direction_id=SERVER_TO_CLIENT,
            rx_direction_id=CLIENT_TO_SERVER,
            fec_debug_side="server",
            fec_profile=self.config.fec_profile,
            congestion_control=self.config.congestion_control,
            allow_insecure_remote=self.config.allow_insecure_remote,
        )
        state = ClientState(queued, conn)
        self.clients[peer] = state
        return state

    def _send_echo(self, state: ClientState, payload: bytes, priority: Priority) -> None:
        decision = state.connection.congestion_decision(priority)
        if not decision.allow_send:
            print(f"echo-shed priority={priority} state={decision.state.name} reason={decision.reason}")
            return

        def send_now() -> None:
            state.connection.send_data(b"server-echo:" + payload, priority)
            state.connection.flush_debug_logs()

        if decision.delay_ms > 0:
            asyncio.get_running_loop().call_later(decision.delay_ms / 1000, send_now)
            print(f"echo-paced priority={priority} delay_ms={decision.delay_ms}")
            return
        send_now()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run an asyncio ARQP echo server with per-client state.")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=9000)
    parser.add_argument("--security", choices=["none", "hmac", "aead"], default="hmac")
    parser.add_argument("--fec-profile", choices=["balanced", "strong"], default="balanced")
    parser.add_argument("--congestion-control", action="store_true")
    parser.add_argument("--allow-insecure-remote", action="store_true")
    parser.add_argument("--batch-size", type=int, default=64)
    return parser.parse_args()


async def main_async() -> None:
    args = parse_args()
    loop = asyncio.get_running_loop()
    config = ServerConfig(
        host=args.host,
        port=args.port,
        security=args.security,
        fec_profile=args.fec_profile,
        congestion_control=args.congestion_control,
        batch_size=args.batch_size,
        allow_insecure_remote=args.allow_insecure_remote,
    )
    transport, _protocol = await loop.create_datagram_endpoint(
        lambda: AsyncARQPServer(config),
        local_addr=(config.host, config.port),
    )
    try:
        await asyncio.Event().wait()
    except KeyboardInterrupt:
        print("async server closed")
    finally:
        transport.close()


def main() -> None:
    asyncio.run(main_async())


if __name__ == "__main__":
    main()
