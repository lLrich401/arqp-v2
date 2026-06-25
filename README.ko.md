# ARQP-v2

[English](README.md) | [한국어](README.ko.md)

**ARQP-v2**는 UDP 위에서 동작하는 priority-aware realtime transport 연구용 프로토타입입니다.

이 프로젝트는 다음 질문을 실험합니다.

> 모든 패킷을 TCP처럼 완전 신뢰 전송으로 만들지 않으면서, 중요한 실시간 패킷의 최종 손실률을 줄일 수 있는가?

ARQP-v2는 packet priority class, XOR 기반 FEC, delayed NACK fallback, recovered DATA delivery, optional payload security를 결합합니다.
저장소에는 ARQP-v2 구현, UDP/TCP baseline, CSV 실험 결과, 그래프 생성 스크립트, 테스트가 포함되어 있습니다.

---

## Project Status

ARQP-v2는 현재 **v1.0-research prototype** 상태입니다.

이 프로젝트는 TCP, QUIC, 또는 production transport protocol을 대체하려는 목적이 아닙니다.
대신 다음 연구 아이디어를 검증합니다.

> Priority-aware recovery는 plain UDP보다 중요한 실시간 패킷의 최종 손실률을 낮출 수 있으며, 모든 패킷을 완전 신뢰 전송으로 처리하지 않아도 된다.

---

## Problem

실시간 애플리케이션에는 보통 여러 종류의 traffic이 섞여 있습니다.

* 가능한 한 도착해야 하는 critical state
* 가벼운 복구가 유용한 protected realtime data
* 오래되면 가치가 떨어지는 fresh state
* 손실을 허용할 수 있는 disposable update

Plain UDP는 latency가 낮지만 packet loss를 복구하지 않습니다.
TCP는 byte stream을 신뢰성 있게 전달하지만, retransmission과 strict ordering 때문에 실시간 상태 동기화에서는 latency가 커질 수 있습니다.

ARQP-v2는 그 중간 지점을 목표로 합니다.

> 중요한 패킷은 보호하고, 가치가 낮은 복구는 피하며, 그 과정에서 발생하는 overhead cost를 명시적으로 측정한다.

---

## Design Goal

ARQP-v2는 하나의 핵심 아이디어를 기준으로 설계되었습니다.

> 모든 패킷이 같은 신뢰성을 필요로 하지는 않는다.

ARQP-v2는 모든 패킷을 동일하게 처리하지 않고, traffic priority에 따라 서로 다른 recovery policy를 적용합니다.

| Priority | Name | Purpose | Recovery Policy |
| --- | --- | --- | --- |
| `R3_CRITICAL` | Critical Reliable | control, session, critical commands | reliable handling / ACK-oriented |
| `R2_PROTECTED` | Protected Realtime | important realtime state | FEC + delayed NACK fallback |
| `R1_FRESH` | Fresh Realtime | old data becomes stale | usually no recovery |
| `R0_DISPOSABLE` | Disposable | low-value updates | loss accepted |

주요 연구 대상은 `R2_PROTECTED` traffic입니다.

---

## TCP / UDP / ARQP-v2 Comparison

### UDP Baseline

* 낮은 latency
* 단순한 packet delivery
* built-in recovery 없음
* packet loss가 그대로 final loss가 됨

### TCP Baseline

* reliable ordered byte-stream delivery
* complete delivery에 강함
* loss가 retransmission latency로 나타남
* 오래된 realtime packet이 stale해지는 상황에는 덜 적합할 수 있음

### ARQP-v2

* UDP를 carrier로 사용
* traffic을 priority로 분리
* `R2_PROTECTED` packet에 FEC 적용
* NACK 전송 전에 짧게 대기
* FEC 성공 시 pending NACK 취소
* 복구된 DATA를 application receive path로 전달
* experiment output에 overhead ratio 표시

ARQP-v2는 모든 상황에서 TCP보다 낫다고 주장하지 않습니다.
이 프로젝트는 full byte-stream reliability보다 selective reliability가 유용한 realtime packet recovery에 초점을 둡니다.

---

## Core Features

* UDP 기반 realtime transport prototype
* Priority 기반 packet class:

  * `R3_CRITICAL`
  * `R2_PROTECTED`
  * `R1_FRESH`
  * `R0_DISPOSABLE`
* `R2_PROTECTED` XOR FEC recovery
* Priority-isolated FEC group
* FEC group key: `(priority, fec_group_id)`
* FEC payload length metadata
* `\x00`로 끝나는 binary payload 보존
* Pending NACK window:

  * `max(20ms, smoothed_rtt_ms * 0.5)`
* FEC recovery 성공 후 NACK cancellation
* Recovered DATA application delivery
* Binary ACK/NACK payload format
* HMAC authentication mode
* ChaCha20-Poly1305 AEAD payload encryption mode
* 실험용 Lossy transport wrapper
* UDP baseline experiment
* TCP baseline experiment
* CSV result generation
* PNG graph generation
* Pytest test suite

---

## Protocol Flow

### Normal DATA Flow

```text
Application payload
-> ARQP packet creation
-> priority assignment
-> optional FEC group insertion
-> optional HMAC / AEAD security
-> UDP send
-> receiver parses packet
-> receiver validates security
-> receiver processes DATA
-> receiver sends ACK when required
-> application receives DATA
```

### R2 Loss Recovery Flow

```text
R2 DATA packet is missing
-> receiver detects DATA sequence gap
-> receiver creates pending NACK
-> receiver waits for FEC repair packet
-> if FEC succeeds:
     recover DATA
     cancel pending NACK
     deliver recovered DATA to application
-> if FEC fails or timeout occurs:
     send NACK
```

### FEC Recovery Flow

```text
R2 DATA group
-> XOR FEC repair packet generated
-> one missing DATA shard can be recovered
-> recovered payload is restored using length metadata
-> recovered DATA is delivered like normal DATA
```

---

## Installation

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .[dev]
```

---

## Run Local Demo

서버 실행:

```powershell
python examples/server.py --security hmac --host 127.0.0.1 --port 19007
```

`R2_PROTECTED` DATA 하나를 manual drop하는 client 실행:

```powershell
python examples/client.py --security hmac --port 19007 --drop-data-seq 3
```

예상 recovery 로그:

```text
recover-success priority=R2_PROTECTED missing_seq=3
nack-cancel missing_seq=3 reason=fec_recovered
received type=DATA payload=b'server-echo:arqp-random-999'
```

---

## AEAD Mode

ARQP-v2는 ChaCha20-Poly1305 AEAD payload encryption을 지원합니다.

서버 실행:

```powershell
python examples/server.py --security aead --host 127.0.0.1 --port 19007
```

클라이언트 실행:

```powershell
python examples/client.py --security aead --port 19007 --drop-data-seq 3
```

지원 security mode:

```text
none
hmac
aead
```

AEAD shared key 설정:

```powershell
$env:ARQP_SHARED_KEY="your-32-byte-or-derived-secret"
```

`ARQP_SHARED_KEY`가 없으면 예제는 development key를 사용하고 warning을 출력합니다.

---

## Experiments

ARQP-v2, UDP baseline, TCP baseline 실험 실행:

```powershell
python experiments/run_all_experiments.py --security hmac --trials 50 --drop-rates 0.0 0.05 0.1 0.2 0.3
```

생성되는 CSV 파일:

```text
results/arqp_results.csv
results/udp_results.csv
results/tcp_results.csv
results/summary.csv
```

그래프 생성:

```powershell
python experiments/plot_results.py
```

생성되는 그래프 파일:

```text
results/final_loss_rate.png
results/critical_delivery_rate.png
results/overhead_ratio.png
results/recovery_success.png
```

위 파일들이 없다면 먼저 `run_all_experiments.py`를 실행한 뒤 `plot_results.py`를 실행하세요.

---

## Experiment Summary

아래 결과는 다음 명령으로 생성되었습니다.

```powershell
python experiments/run_all_experiments.py --security hmac --trials 50 --drop-rates 0.0 0.05 0.1 0.2 0.3
```

| drop_rate | ARQP-v2 final loss | UDP final loss | ARQP-v2 critical delivery | UDP critical delivery | ARQP-v2 overhead ratio |
| --------: | -----------------: | -------------: | ------------------------: | --------------------: | ---------------------: |
|      0.00 |             0.0000 |         0.0000 |                    1.0000 |                1.0000 |                 0.6750 |
|      0.05 |             0.0000 |         0.0550 |                    0.9700 |                0.9300 |                 0.6778 |
|      0.10 |             0.0075 |         0.1025 |                    0.9450 |                0.8750 |                 0.6807 |
|      0.20 |             0.0525 |         0.2175 |                    0.8300 |                0.7650 |                 0.6895 |
|      0.30 |             0.0875 |         0.3225 |                    0.7100 |                0.6600 |                 0.6974 |

Simulated lossy environment에서 ARQP-v2는 모든 non-zero drop rate에서 UDP baseline보다 final packet loss를 줄였습니다.

그 대가로 overhead가 존재합니다.
ARQP-v2는 header, ACK/NACK control, FEC repair packet, optional security metadata에 추가 bytes를 사용합니다.

---

## Result Interpretation

중요 column:

| Column | Meaning |
| --- | --- |
| `raw_loss_rate` | recovery 전 관측된 DATA sequence gap |
| `final_loss_rate` | FEC/NACK 처리 후에도 남은 loss |
| `critical_delivery_rate` | 중요한 traffic의 delivery rate |
| `overhead_ratio` | 전체 transmitted bytes 대비 protocol overhead |
| `recovery_success_count` | trial당 평균 FEC recovery 횟수 |

이 연구에서 기대하는 결과는 overhead가 0인 것이 아닙니다.

ARQP-v2는 중요한 packet delivery를 개선하기 위해 추가 bandwidth를 사용합니다.
실험은 그 비용이 plain UDP 대비 final loss 감소로 이어지는지를 확인합니다.

요약:

> ARQP-v2는 중요한 패킷에 selective recovery를 적용해 final loss를 줄이며, 필요한 bandwidth overhead를 명시적으로 드러낸다.

보고서형 해석은 `docs/result_analysis.md`를 참고하세요.

---

## TCP Baseline Note

TCP와 ARQP-v2는 최적화 목표가 다릅니다.

TCP는 reliable ordered byte-stream delivery를 제공합니다.
ARQP-v2는 priority-classified datagram에 selective recovery를 제공합니다.

따라서 TCP는 참고 기준으로 포함되며, packet-loss behavior의 직접 비교 대상은 UDP baseline입니다.

---

## Limitations

자세한 내용은 `docs/limitations.md`를 참고하세요.

요약:

* XOR FEC는 group당 1개 손실 복구에 강합니다.
* 같은 group에서 여러 개가 손실되면 현재 FEC scheme으로 완전 복구하기 어렵습니다.
* 높은 drop-rate 환경에서는 recovery effectiveness가 제한됩니다.
* 실험은 local packet loss simulation 기반입니다.
* 이 프로젝트는 production transport가 아니라 research prototype입니다.
* Production-grade congestion control은 완전 구현되어 있지 않습니다.
* QUIC DATAGRAM integration은 future work입니다.
* Reed-Solomon, RaptorQ 등 advanced FEC는 future work입니다.
* 대규모 multi-client validation은 future work입니다.
* 실제 wide-area network deployment testing은 future work입니다.

이 한계들은 숨겨진 가정이 아니라 의도적으로 설정한 연구 범위입니다.

---

## Folder Structure

```text
src/arqp/              Protocol implementation
src/arqp/transport/    UDP transport and lossy transport wrappers
examples/              Local client/server demos
experiments/           ARQP, UDP, TCP experiments and plotting scripts
docs/                  Protocol notes, result analysis, limitations
tests/                 Pytest coverage
results/               Generated CSV and PNG experiment outputs
```

---

## Testing

전체 테스트 실행:

```powershell
pytest
```

예상 결과:

```text
49 passed
```

---

## Reproducibility Checklist

공개 또는 제출 전에 확인할 항목:

* `pytest` passes
* `run_all_experiments.py` runs
* `plot_results.py` runs
* UDP baseline comparison is available
* TCP baseline reference is available
* `results/summary.csv` is generated
* result graphs are generated
* limitations are documented
* README contains experiment results
* license file exists

---

## Release Notes

권장 release tag:

```text
v1.0-research
```

이 release에는 다음이 포함됩니다.

* ARQP-v2 protocol prototype
* priority-aware packet handling
* `R2_PROTECTED` FEC recovery
* delayed NACK fallback
* NACK cancellation after FEC success
* recovered DATA delivery
* HMAC security mode
* AEAD security mode
* UDP baseline experiment
* TCP baseline experiment
* CSV result output
* PNG graph generation
* pytest test coverage

---

## License

This project is released under the MIT License.

```text
MIT License

Copyright (c) 2026 lLrich

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files, to deal in the Software
without restriction, including without limitation the rights to use, copy,
modify, merge, publish, distribute, sublicense, and/or sell copies of the
Software, and to permit persons to whom the Software is furnished to do so,
subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED AS IS, WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

권장 repository structure:

```text
README.md
README.ko.md
LICENSE
```

전체 MIT License 전문은 project root의 별도 `LICENSE` file에도 두는 것을 권장합니다.
