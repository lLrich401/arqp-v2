from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def wait_for_server_ready(process: subprocess.Popen[str], timeout: float = 5.0) -> str:
    deadline = time.time() + timeout
    output = []
    assert process.stdout is not None
    while time.time() < deadline:
        line = process.stdout.readline()
        if line:
            output.append(line)
            if "ARQP server listening" in line:
                return "".join(output)
        if process.poll() is not None:
            break
    remaining = process.stdout.read() if process.stdout is not None else ""
    raise AssertionError("server did not become ready\n" + "".join(output) + remaining)


def test_examples_recover_dropped_r2_packet_and_echo() -> None:
    port = free_udp_port()
    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"
    server = subprocess.Popen(
        [
            sys.executable,
            str(ROOT / "examples" / "server.py"),
            "--security",
            "hmac",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
        ],
        cwd=ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        server_output = wait_for_server_ready(server)
        client = subprocess.run(
            [
                sys.executable,
                str(ROOT / "examples" / "client.py"),
                "--security",
                "hmac",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--drop-data-seq",
                "3",
            ],
            cwd=ROOT,
            env=env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=10,
            check=False,
        )
        assert client.returncode == 0, client.stdout
        assert "sent hello seq=2147483648" in client.stdout
        assert "received type=DATA" in client.stdout
        assert "server-echo:arqp-random-999" in client.stdout
    finally:
        server.terminate()
        try:
            remaining_output, _ = server.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
            remaining_output, _ = server.communicate(timeout=5)

    combined_server_output = server_output + remaining_output
    assert "recover-success priority=R2_PROTECTED" in combined_server_output
    assert "sent echo for recovered seq=3" in combined_server_output
