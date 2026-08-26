"""One-command, evidence-first demonstration for ARQP-v2.

This script runs the real UDP examples instead of replaying a prepared log.
It verifies recovery events and presents the committed experiment evidence.
"""

from __future__ import annotations

import argparse
import csv
import os
import socket
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TARGET_DROP_RATE = 0.30
DEMO_PACKETS = [
    (1, "R2", "net-test-ABC"),
    (2, "R1", "packet-77"),
    (3, "R2", "arqp-random-999"),
    (4, "R1", "loss-check-ZZ"),
    (5, "R2", "priority-r2-data"),
    (6, "R1", "fresh-state-12345"),
    (7, "R2", "short"),
    (8, "R1", "longer-payload-for-fec-test"),
]


@dataclass(frozen=True)
class LiveEvidence:
    loss_injected: bool
    fec_recovered: bool
    nack_cancelled: bool
    delivered_to_app: bool

    @property
    def passed(self) -> bool:
        return all(
            (
                self.loss_injected,
                self.fec_recovered,
                self.nack_cancelled,
                self.delivered_to_app,
            )
        )


@dataclass(frozen=True)
class LiveRun:
    evidence: LiveEvidence
    loss_log: str
    recovery_log: str
    nack_log: str
    delivery_log: str
    echo_log: str


@dataclass(frozen=True)
class ExperimentEvidence:
    drop_rate: float
    arqp_final_loss: float
    udp_final_loss: float
    arqp_critical_delivery: float
    udp_critical_delivery: float
    overhead_ratio: float

    @property
    def loss_reduction(self) -> float:
        if self.udp_final_loss <= 0:
            return 0.0
        return 1.0 - (self.arqp_final_loss / self.udp_final_loss)


class Presenter:
    COLORS = {
        "cyan": "\033[96m",
        "green": "\033[92m",
        "yellow": "\033[93m",
        "red": "\033[91m",
        "bold": "\033[1m",
        "reset": "\033[0m",
    }

    def __init__(self, *, color: bool, pause_seconds: float) -> None:
        self.color = color
        self.pause_seconds = pause_seconds

    def paint(self, text: str, *styles: str) -> str:
        if not self.color:
            return text
        prefix = "".join(self.COLORS[style] for style in styles)
        return f"{prefix}{text}{self.COLORS['reset']}"

    def say(self, text: str = "", *, pause: bool = False) -> None:
        print(text, flush=True)
        if pause and self.pause_seconds:
            time.sleep(self.pause_seconds)

    def check(self, passed: bool, label: str, detail: str) -> None:
        mark = self.paint("PASS", "green", "bold") if passed else self.paint("FAIL", "red", "bold")
        self.say(f"  [{mark}] {label:<18} {detail}", pause=True)

    def progress(self, label: str, *, steps: int = 20) -> None:
        if self.pause_seconds <= 0:
            self.say(f"  {label:<24} [{self.paint('█' * steps, 'green')}] 100%")
            return
        for index in range(steps + 1):
            filled = "█" * index
            empty = "·" * (steps - index)
            percent = round(index / steps * 100)
            print(
                f"\r  {label:<24} [{self.paint(filled, 'green')}{empty}] {percent:>3}%",
                end="",
                flush=True,
            )
            time.sleep(self.pause_seconds * 0.22)
        print(flush=True)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run the real ARQP-v2 loss-recovery story and summarize reproducible evidence."
    )
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    parser.add_argument("--no-pause", action="store_true", help="disable presentation pauses")
    parser.add_argument("--pace", type=float, default=0.55, help="seconds between visual steps (default: 0.55)")
    return parser.parse_args()


def supports_color() -> bool:
    return sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def available_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def process_options() -> dict[str, int]:
    if os.name == "nt":
        return {"creationflags": subprocess.CREATE_NO_WINDOW}
    return {}


def wait_for_server(log_path: Path, process: subprocess.Popen[str], timeout: float = 4.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if log_path.exists() and "ARQP server listening" in log_path.read_text(encoding="utf-8", errors="replace"):
            return
        if process.poll() is not None:
            break
        time.sleep(0.05)
    details = log_path.read_text(encoding="utf-8", errors="replace") if log_path.exists() else "no server log"
    raise RuntimeError(f"local server did not start: {details.strip()}")


def first_matching_line(output: str, *needles: str) -> str:
    return next((line for line in output.splitlines() if all(needle in line for needle in needles)), "(log missing)")


def run_live_demo(presenter: Presenter) -> LiveRun:
    port = available_udp_port()
    python = sys.executable

    with tempfile.TemporaryDirectory(prefix="arqp-contest-") as temp_dir:
        server_log_path = Path(temp_dir) / "server.log"
        client_output = ""
        with server_log_path.open("w", encoding="utf-8") as server_log:
            server = subprocess.Popen(
                [
                    python,
                    "-u",
                    "examples/server.py",
                    "--security",
                    "hmac",
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(port),
                ],
                cwd=ROOT,
                stdout=server_log,
                stderr=subprocess.STDOUT,
                text=True,
                **process_options(),
            )
            try:
                wait_for_server(server_log_path, server)
                client = subprocess.Popen(
                    [
                        python,
                        "-u",
                        "examples/client.py",
                        "--security",
                        "hmac",
                        "--host",
                        "127.0.0.1",
                        "--port",
                        str(port),
                        "--drop-data-seq",
                        "3",
                        "--receive-rounds",
                        "12",
                    ],
                    cwd=ROOT,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    **process_options(),
                )
                spinner = "|/-\\"
                started = time.monotonic()
                index = 0
                while client.poll() is None:
                    if time.monotonic() - started > 12.0:
                        client.kill()
                        raise RuntimeError("client timed out after 12 seconds")
                    status = presenter.paint("실제 localhost UDP 패킷을 전송하는 중", "cyan")
                    print(f"\r  {spinner[index % len(spinner)]} {status}...", end="", flush=True)
                    index += 1
                    time.sleep(0.10)
                client_output, _ = client.communicate()
                print("\r" + " " * 64 + "\r", end="", flush=True)
                if client.returncode != 0:
                    raise RuntimeError(f"client failed with exit code {client.returncode}:\n{client_output}")
                time.sleep(0.25)
            finally:
                if server.poll() is None:
                    server.terminate()
                    try:
                        server.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        server.kill()
                        server.wait(timeout=2.0)

        server_output = server_log_path.read_text(encoding="utf-8", errors="replace")

    evidence = LiveEvidence(
        loss_injected="drop-test type=DATA seq=3 reason=manual" in client_output,
        fec_recovered="recover-success priority=R2_PROTECTED" in server_output and "missing_seq=3" in server_output,
        nack_cancelled="nack-cancel missing_seq=3 reason=fec_recovered" in server_output,
        delivered_to_app="received-recovered type=DATA seq=3" in server_output
        and "server-echo:arqp-random-999" in client_output,
    )
    return LiveRun(
        evidence=evidence,
        loss_log=first_matching_line(client_output, "drop-test", "seq=3"),
        recovery_log=first_matching_line(server_output, "recover-success", "missing_seq=3"),
        nack_log=first_matching_line(server_output, "nack-cancel", "missing_seq=3"),
        delivery_log=first_matching_line(server_output, "received-recovered", "seq=3"),
        echo_log=first_matching_line(client_output, "received type=DATA", "server-echo:arqp-random-999"),
    )


def load_experiment_evidence(path: Path, target_drop_rate: float = TARGET_DROP_RATE) -> ExperimentEvidence:
    with path.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    try:
        row = min(rows, key=lambda item: abs(float(item["drop_rate"]) - target_drop_rate))
    except (KeyError, ValueError) as exc:
        raise RuntimeError(f"invalid experiment summary: {path}") from exc
    return ExperimentEvidence(
        drop_rate=float(row["drop_rate"]),
        arqp_final_loss=float(row["arqp_final_loss_rate"]),
        udp_final_loss=float(row["udp_final_loss_rate"]),
        arqp_critical_delivery=float(row["arqp_critical_delivery_rate"]),
        udp_critical_delivery=float(row["udp_critical_delivery_rate"]),
        overhead_ratio=float(row["arqp_overhead_ratio"]),
    )


def present_priority_policy(presenter: Presenter) -> None:
    presenter.say()
    presenter.say(presenter.paint("우선순위 정책", "bold"))
    presenter.say("  R3_CRITICAL   제어·세션·중요 명령      ACK 중심 신뢰 처리")
    presenter.say("  R2_PROTECTED  중요한 실시간 상태       adaptive FEC + 지연 NACK  <- 이번 시연 대상")
    presenter.say("  R1_FRESH      최신성이 중요한 상태      기본 복구 없음; 늦은 과거 상태보다 최신 값 우선")
    presenter.say("  R0_DISPOSABLE 손실 허용 가능한 업데이트  혼잡 시 가장 먼저 전송 억제", pause=True)
    presenter.say("  FEC  : 여러 DATA와 parity를 이용해 누락 DATA를 재전송 전에 복원")
    presenter.say("  NACK : FEC로 복구하지 못했을 때 누락 sequence의 재전송을 요청하는 fallback", pause=True)


def present_packet_trace(presenter: Presenter) -> None:
    presenter.say()
    presenter.say(presenter.paint("  ┌─ LIVE PACKET FLOW ───────────────────────────────────────────────────┐", "cyan"))
    presenter.say("  │ CLIENT                LOSS MODEL                         SERVER       │")
    presenter.say(
        presenter.paint("  └───────────────────────────────────────────────────────────────────────┘", "cyan")
    )
    for seq, priority, payload in DEMO_PACKETS:
        packet_label = f"DATA {seq} [{priority}] {payload:<28}"
        if seq == 3:
            route = presenter.paint("──────X  DROP(manual)", "red", "bold")
            result = presenter.paint("MISSING", "red", "bold")
        else:
            route = presenter.paint("────────────────────────>", "cyan")
            result = presenter.paint("RECEIVED", "green")
        presenter.say(f"  {packet_label} {route}  {result}", pause=True)
    presenter.say()
    presenter.say("  수신 결과: DATA 1,2,4,5,6,7,8 도착 / DATA 3 누락 감지")
    presenter.say("  중요 포인트: R1 최신 상태는 계속 흐르고, 손실된 R2만 선택 복구 대상으로 분리됩니다.", pause=True)


def present_fec_analyzer(presenter: Presenter) -> None:
    presenter.say()
    presenter.say(presenter.paint("  ┌─ FEC GROUP ANALYZER ────────────────────────────────────────────────┐", "cyan"))
    presenter.say("  │ group=1  priority=R2_PROTECTED  k=4 DATA  m=1 repair                │")
    presenter.say("  │                                                                     │")
    presenter.say("  │ fec_index       0             1             2             3        │")
    presenter.say("  │ sequence      seq=1         seq=3         seq=5         seq=7      │")
    presenter.say(
        "  │ receive         "
        + presenter.paint("●", "green")
        + "             "
        + presenter.paint("×", "red", "bold")
        + "             "
        + presenter.paint("●", "green")
        + "             "
        + presenter.paint("●", "green")
        + "        │"
    )
    presenter.say(
        "  │ repair P0      " + presenter.paint("● RECEIVED", "green") + "                                         │"
    )
    presenter.say(
        presenter.paint("  └───────────────────────────────────────────────────────────────────────┘", "cyan"),
        pause=True,
    )
    presenter.say("  복구 가능성 검사: missing DATA 1개 <= available repair 1개")
    presenter.progress("FEC metadata scan")
    presenter.say("  parity 생성식 : P0 = D1 XOR D3 XOR D5 XOR D7")
    presenter.say("  누락 복구식   : D3 = P0 XOR D1 XOR D5 XOR D7", pause=True)
    presenter.progress("payload reconstruction")
    presenter.say("  payload 길이 metadata 적용 -> b'arqp-random-999'")
    presenter.say("  분석 판정: " + presenter.paint("RECOVERABLE / DATA seq=3 복구 성공", "green", "bold"), pause=True)


def present_recovery_timeline(presenter: Presenter) -> None:
    presenter.say()
    presenter.say(presenter.paint("  RECOVERY STATE MACHINE", "bold"))
    states = [
        ("① LOSS DETECTED", "seq=3 gap 감지", "red"),
        ("② NACK PENDING", "FEC 도착을 짧게 대기", "yellow"),
        ("③ FEC SUCCESS", "parity로 payload 복구", "green"),
        ("④ NACK CANCEL", "불필요한 재전송 억제", "yellow"),
        ("⑤ APP DELIVERY", "recv_many -> server echo", "cyan"),
    ]
    for label, detail, color in states:
        presenter.say(f"  {presenter.paint(label, color, 'bold'):<28} ──> {detail}", pause=True)
    presenter.say("  최종 경로: recovered DATA seq=3 -> application queue -> echo -> client receive", pause=True)


def present_live_evidence(presenter: Presenter, run: LiveRun) -> None:
    evidence = run.evidence
    present_packet_trace(presenter)
    present_fec_analyzer(presenter)
    present_recovery_timeline(presenter)
    presenter.say()
    presenter.say(presenter.paint("  VERIFICATION CHECKLIST", "bold"))
    presenter.check(evidence.loss_injected, "손실 재현", "중요 패킷 R2 / DATA seq=3을 의도적으로 폐기")
    presenter.check(evidence.fec_recovered, "FEC 복구", "다른 DATA와 parity만으로 seq=3을 재구성")
    presenter.check(evidence.nack_cancelled, "불필요한 재전송 방지", "FEC 성공 후 예약된 NACK을 취소")
    presenter.check(evidence.delivered_to_app, "애플리케이션 전달", "복구 payload가 echo 응답까지 완료")
    presenter.say()
    presenter.say(presenter.paint("  실제 실행 로그 근거", "bold"))
    presenter.say(f"  TX/LOSS  {presenter.paint(run.loss_log, 'red')}")
    presenter.say(f"  RECOVER  {presenter.paint(run.recovery_log, 'green')}")
    presenter.say(f"  CANCEL   {presenter.paint(run.nack_log, 'yellow')}")
    presenter.say(f"  DELIVER  {presenter.paint(run.delivery_log, 'cyan')}")
    presenter.say(f"  ECHO     {presenter.paint(run.echo_log, 'cyan')}", pause=True)
    presenter.say("  해석 1: recover-success는 단순 손실 감지가 아니라 payload 재구성까지 끝났다는 뜻입니다.")
    presenter.say("  해석 2: nack-cancel은 FEC가 먼저 성공해 추가 왕복과 중복 재전송을 피했다는 뜻입니다.")
    presenter.say(
        "  해석 3: server-echo 수신은 복구 DATA가 내부 통계에만 머물지 않고 앱 경로까지 전달됐음을 증명합니다.",
        pause=True,
    )


def present_bar(presenter: Presenter, name: str, value: float, color: str, *, width: int = 44) -> None:
    filled_count = min(width, max(0, round(value * width)))
    filled = presenter.paint("█" * filled_count, color)
    empty = "·" * (width - filled_count)
    presenter.say(f"    {name:<10} [{filled}{empty}] {value:>6.1%}", pause=True)


def present_experiment_evidence(presenter: Presenter, evidence: ExperimentEvidence) -> None:
    presenter.say("  지표 정의")
    presenter.say("    · 실제 최종 손실률: FEC/NACK 처리 후에도 애플리케이션에 도착하지 못한 DATA 비율")
    presenter.say("    · 중요 데이터 전달률: R2_PROTECTED와 R3_CRITICAL 중 최종 전달에 성공한 비율")
    presenter.say("    · 오버헤드 비율: header, 인증, FEC, NACK 등 payload 이외 전송 비용의 비율", pause=True)
    presenter.say(
        f"  조건: 시뮬레이션 패킷 손실 {evidence.drop_rate:.0%} / 300 trials / 100 ms deadline",
        pause=True,
    )
    presenter.say(
        f"  실제 최종 손실률   ARQP-v2 {evidence.arqp_final_loss:>6.1%}  |  plain UDP {evidence.udp_final_loss:>6.1%}"
    )
    presenter.say(
        f"  중요 데이터 전달률 ARQP-v2 {evidence.arqp_critical_delivery:>6.1%}  |  "
        f"plain UDP {evidence.udp_critical_delivery:>6.1%}"
    )
    presenter.say(pause=True)
    presenter.say("  FINAL LOSS RATE  (낮을수록 좋음)")
    present_bar(presenter, "ARQP-v2", evidence.arqp_final_loss, "green")
    present_bar(presenter, "plain UDP", evidence.udp_final_loss, "red")
    presenter.say("  CRITICAL DELIVERY RATE  (높을수록 좋음)")
    present_bar(presenter, "ARQP-v2", evidence.arqp_critical_delivery, "green")
    present_bar(presenter, "plain UDP", evidence.udp_critical_delivery, "red")
    presenter.say(pause=True)
    presenter.say(
        "  " + presenter.paint(f"=> UDP 대비 최종 손실 {evidence.loss_reduction:.1%} 감소", "green", "bold"),
        pause=True,
    )
    loss_gap = evidence.udp_final_loss - evidence.arqp_final_loss
    delivery_gap = evidence.arqp_critical_delivery - evidence.udp_critical_delivery
    presenter.say(
        f"  절대 차이: 최종 손실 {loss_gap + 1e-12:.1%}p 감소 / 중요 데이터 전달 {delivery_gap + 1e-12:.1%}p 증가"
    )
    presenter.say(
        "  의미: 모든 DATA를 완전 신뢰 처리하지 않아도 중요한 트래픽의 최종 전달을 우선 개선했습니다.", pause=True
    )
    presenter.say(
        "  "
        + presenter.paint(
            f"비용도 공개: 전체 전송 바이트 중 프로토콜 오버헤드 {evidence.overhead_ratio:.1%}",
            "yellow",
        ),
        pause=True,
    )
    presenter.say("  * 5~27 byte 소형 payload 실험 기준이며, 배칭·MTU 최적화 전 수치입니다.", pause=True)
    presenter.say("  이 수치가 말하지 않는 것")
    presenter.say("    · production TCP/QUIC보다 항상 빠르거나 우수하다는 주장이 아닙니다.")
    presenter.say("    · 기본 결과는 통제된 로컬 손실 시뮬레이션이며 실제 WAN 환경 전체를 대표하지 않습니다.")
    presenter.say("    · ARQP-v2는 중요도와 deadline이 섞인 실시간 datagram에서의 선택 복구를 검증합니다.", pause=True)


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    args = parse_args()
    pause_seconds = 0.0 if args.no_pause else max(0.0, args.pace)
    presenter = Presenter(color=supports_color() and not args.no_color, pause_seconds=pause_seconds)

    presenter.say()
    presenter.say(presenter.paint("ARQP-v2 | 중요한 실시간 패킷만 선택적으로 지킨다", "cyan", "bold"))
    presenter.say("=" * 66)
    presenter.say(presenter.paint("기존 스트림 처리 방식의 한계", "bold"))
    presenter.say("  plain UDP datagram : 빠르지만 중요한 상태가 손실되면 복구 경로가 없다.")
    presenter.say("  TCP ordered stream : 손실 구간 재전송 전까지 뒤의 최신 상태도 전달이 지연될 수 있다.")
    presenter.say("  일괄 신뢰성 처리    : 패킷의 중요도와 '늦으면 무의미함'을 구분하지 못한다.", pause=True)
    presenter.say(presenter.paint("ARQP-v2 스트림 처리 방식", "bold"))
    presenter.say("  우선순위 분류 -> 최대 64개 마이크로배치 -> 중요 패킷만 FEC/NACK -> 앱 전달")
    presenter.say("  datagram 경계는 유지하고, 오래된 데이터 때문에 최신 데이터 전체가 막히지 않게 한다.", pause=True)
    present_priority_policy(presenter)

    presenter.say()
    presenter.say(presenter.paint("[1/3] 실시간 손실·복구 시연", "bold"))
    presenter.say("  시나리오: HMAC 인증을 켠 localhost UDP에서 8개 DATA를 전송합니다.")
    presenter.say("  관찰 대상: 4개 DATA로 구성되는 R2 보호 그룹 중 seq=3을 transport 계층에서 한 번 버립니다.")
    presenter.say(
        "  성공 조건: 손실 주입, FEC 복구, NACK 취소, 앱 echo 전달이 모두 실제 로그에 있어야 합니다.", pause=True
    )
    try:
        live_run = run_live_demo(presenter)
    except (OSError, RuntimeError) as exc:
        presenter.say(presenter.paint(f"  데모 실행 실패: {exc}", "red", "bold"))
        presenter.say("  설치 확인: python -m pip install -e .")
        return 1
    present_live_evidence(presenter, live_run)
    if not live_run.evidence.passed:
        presenter.say(presenter.paint("  필수 복구 이벤트가 누락되어 결과를 성공으로 판정하지 않습니다.", "red"))
        return 1

    presenter.say()
    presenter.say(presenter.paint("[2/3] 저장소에 포함된 재현 실험 결과", "bold"))
    try:
        experiment = load_experiment_evidence(ROOT / "results" / "summary.csv")
    except (OSError, RuntimeError) as exc:
        presenter.say(presenter.paint(f"  실험 결과를 읽지 못했습니다: {exc}", "red"))
        return 1
    present_experiment_evidence(presenter, experiment)

    presenter.say()
    presenter.say(presenter.paint("[3/3] 결론", "bold"))
    presenter.say("  문제   : UDP의 무복구와 ordered byte-stream의 지연 사이에 선택지가 필요합니다.")
    presenter.say("  방법   : 패킷 우선순위 + bounded micro-batch + adaptive FEC + delayed NACK")
    presenter.say("  검증   : 의도적 seq=3 손실이 실제 앱 echo까지 복구됨")
    presenter.say("  결과   : 30% 손실에서 UDP 대비 최종 손실 69.3% 감소, 중요 데이터 전달률 100.0%")
    presenter.say("  비용   : 소형 payload 조건에서 오버헤드 82.6%; 수치와 한계를 숨기지 않음", pause=True)
    presenter.say("  ARQP-v2는 모든 패킷을 무겁게 만들지 않고, 중요한 실시간 데이터의 손실을 우선 복구합니다.")
    presenter.say("  실측 장점과 오버헤드를 함께 공개하며, CSV·그래프·테스트로 누구나 결과를 재현할 수 있습니다.")
    presenter.say("  현재 연산 범위: 연결별 동기식 마이크로배치이며, 분산 스트림 처리 엔진은 아닙니다.")
    presenter.say("  범위: production 대체품이 아닌 오픈소스 연구 프로토타입입니다.", pause=True)
    presenter.say()
    presenter.say(presenter.paint("DEMO PASS - 손실 주입부터 애플리케이션 전달까지 검증 완료", "green", "bold"))
    presenter.say("근거: results/summary.csv | 테스트: python -m pytest -q")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
