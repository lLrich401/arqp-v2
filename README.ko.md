# ARQP-v2

[English](README.md) | [한국어](README.ko.md)

**ARQP-v2**는 우선순위 기반 실시간 UDP 전송 연구 프로토타입입니다. FEC, 지연 NACK, 복구된 DATA 전달, HMAC/AEAD 보안, UDP/TCP baseline 실험을 포함합니다.

핵심 질문은 다음과 같습니다.

> 모든 패킷을 TCP처럼 완전 신뢰성으로 처리하지 않고도, 중요한 실시간 패킷의 최종 손실을 줄일 수 있는가?

ARQP-v2는 패킷을 우선순위로 나누고, 중요한 데이터에만 선택적으로 복구 비용을 사용합니다. 이 저장소는 프로토콜 구현, UDP/TCP baseline, 재현 가능한 CSV/PNG 실험 결과, 문서, 테스트를 함께 제공합니다.

## 1분 심사용 데모

설치 후 아래 **한 명령**만 실행하면 문제 정의, 실제 패킷 손실, FEC 복구, NACK 취소, 애플리케이션 전달, UDP 비교 수치와 비용까지 순서대로 확인할 수 있습니다.

```powershell
python contest_demo.py
```

이 데모는 준비된 성공 로그를 재생하지 않습니다. 매번 localhost UDP 서버와 클라이언트를 직접 실행해 `R2_PROTECTED` 패킷 하나를 버리고, 필수 복구 이벤트 네 가지를 실제 로그에서 검증합니다. 하나라도 확인되지 않으면 `DEMO PASS`를 출력하지 않고 종료 코드 `1`을 반환합니다.

기본 출력은 영상 촬영에 바로 사용할 수 있도록 우선순위 정책, FEC/NACK 용어, DATA 1~8 패킷 흐름, FEC 그룹 분석, XOR 복구식, 복구 상태 머신, 원본 로그, 결과 막대그래프와 한계까지 보여줍니다. 촬영 속도를 더 늦추려면 `python contest_demo.py --pace 0.8`, 지연 없이 빠르게 검증만 하려면 `python contest_demo.py --no-pause`를 사용합니다.

제출용 한국어 음성·자막 MP4를 다시 생성하려면 다음 한 명령을 실행합니다. 실제 복구 데모가 실패하면 영상도 생성되지 않습니다.

```powershell
powershell -ExecutionPolicy Bypass -File video/build_submission_video.ps1
```

완성 파일은 `submission/ARQP-v2-open-source-contest.mp4`에 생성됩니다.

---

## 현재 상태

ARQP-v2는 **v1.0.0rc1 연구 프로토타입**입니다.

운영 환경에서 TCP, QUIC, 검증된 production transport를 대체하려는 목적이 아닙니다. 이 프로젝트의 목적은 다음 아이디어를 실험으로 보여주는 것입니다.

> 우선순위 기반 선택적 복구는 plain UDP보다 중요한 실시간 패킷의 최종 손실을 줄일 수 있으며, 그 비용은 overhead 지표로 투명하게 측정할 수 있다.

---

## 문제 정의

실시간 애플리케이션의 트래픽은 보통 한 종류가 아닙니다.

* 반드시 도착해야 하는 제어 메시지
* 가능한 한 복구해야 하는 중요한 실시간 상태
* 오래되면 의미가 줄어드는 최신 상태
* 손실되어도 괜찮은 낮은 가치의 업데이트

UDP는 빠르지만 손실을 복구하지 않습니다. TCP는 높은 신뢰성을 제공하지만 재전송과 순서 보장이 실시간 상태 동기화에는 지연으로 작용할 수 있습니다.

ARQP-v2는 이 사이를 목표로 합니다.

> 중요한 패킷은 보호하고, 낮은 가치의 패킷은 과도하게 복구하지 않으며, 그 비용을 명확히 측정한다.

---

## 우선순위 정책

| Priority | 이름 | 목적 | 복구 정책 |
| --- | --- | --- | --- |
| `R3_CRITICAL` | Critical Reliable | 제어, 세션, 중요 명령 | ACK 중심 신뢰 처리 |
| `R2_PROTECTED` | Protected Realtime | 중요한 실시간 상태 | adaptive FEC + 지연 NACK |
| `R1_FRESH` | Fresh Realtime | 오래되면 무의미한 상태 | 기본적으로 복구하지 않음 |
| `R0_DISPOSABLE` | Disposable | 낮은 가치의 업데이트 | 손실 허용 |

주요 연구 대상은 `R2_PROTECTED` 트래픽입니다.

---

## 주요 기능

* UDP 기반 실시간 전송 프로토타입
* HELLO preflight handshake
* `R3_CRITICAL`, `R2_PROTECTED`, `R1_FRESH`, `R0_DISPOSABLE` 우선순위
* `R2_PROTECTED` weighted parity FEC 복구
* 높은 손실 실험용 선택 기능인 `strong` FEC profile
* 우선순위별 FEC 그룹 분리
* FEC payload 길이 및 DATA sequence metadata
* 우선순위별 adaptive FEC 손실 추정
* 낮은 손실률에서 R2 FEC overhead 절감
* 지연 NACK 및 FEC 성공 시 NACK 취소
* 우선순위 기반 shed/pacing 결정을 제공하는 안정형 congestion helper
* deadline 초과 예상 retransmission skip
* 복구된 DATA를 애플리케이션 receive path로 전달
* batch receive API: `recv_many(max_packets=64)`
* HMAC 인증 모드
* ChaCha20-Poly1305 AEAD 암호화 모드
* UDP/TCP baseline 실험
* asyncio 기반 멀티 클라이언트 echo 서버 예제
* Linux WAN/netem 장기 측정 하니스
* 논문/보고서 스타일 성능 리포트 생성기
* `--jobs` 기반 drop-rate 병렬 실험 실행
* CSV/PNG 결과 생성
* benchmark JSON 결과 생성
* pytest 기반 회귀 테스트

---

## 설치

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .[dev]
```

---

## 로컬 데모

발표·심사용 통합 데모(권장):

```powershell
python contest_demo.py
```

아래는 서버와 클라이언트를 직접 관찰하거나 별도로 제어할 때 사용하는 저수준 실행 방법입니다.

서버 실행:

```powershell
python examples/server.py --security hmac --host 127.0.0.1 --port 19007
```

asyncio 멀티 클라이언트 서버 실행:

```powershell
python examples/async_server.py --security hmac --host 127.0.0.1 --port 19007 --fec-profile strong --congestion-control
```

클라이언트 실행:

```powershell
python examples/client.py --security hmac --port 19007 --drop-data-seq 3
```

예상 로그:

```text
sent hello seq=2147483648
recover-success priority=R2_PROTECTED missing_seq=3
nack-cancel missing_seq=3 reason=fec_recovered
received type=DATA payload=b'server-echo:arqp-random-999'
```

---

## AEAD 보안 모드

AEAD 모드는 ChaCha20-Poly1305로 payload를 암호화하고 header를 AAD로 인증합니다.

```powershell
$env:ARQP_SHARED_KEY="your-32-byte-or-derived-secret"
python examples/server.py --security aead --host 127.0.0.1 --port 19007
python examples/client.py --security aead --port 19007 --drop-data-seq 3
```

`ARQP_SHARED_KEY`가 없으면 로컬 데모를 위해 공개 development key로 fallback하고 강한 경고를 출력합니다. 이 fallback은 production이나 공유 네트워크에서 안전하지 않습니다.

---

## 실험 실행

전체 ARQP-v2, UDP, TCP-like baseline 실험:

```powershell
python experiments/run_all_experiments.py --security aead --trials 300 --deadline-ms 100 --drop-rates 0.0 0.05 0.1 0.2 0.3 0.4 0.5 0.6 0.7 0.8 --results-dir results
```

drop-rate별 병렬 실행:

```powershell
python experiments/run_all_experiments.py --security aead --trials 300 --deadline-ms 100 --drop-rates 0.0 0.05 0.1 0.2 0.3 0.4 0.5 0.6 0.7 0.8 --results-dir results --jobs 4
```

그래프 생성:

```powershell
python experiments/plot_results.py --results-dir results
```

benchmark JSON 생성:

```powershell
python experiments/arqp_benchmark.py --mode all --count 1000 --payload-size 128 --json --output results/benchmark.json
```

보고서 스타일 성능 분석 생성:

```powershell
python experiments/generate_report.py --summary results/summary.csv --benchmark results/benchmark.json --output docs/performance_report.md
```

Linux WAN/netem 장기 측정:

```bash
python experiments/long_run_netem.py --profile random_5 --interface eth0 --apply-netem --start-local-server --duration-sec 600 --pps 20 --results-dir results/wan
```

먼저 `--dry-run`으로 `tc netem` 명령을 확인하는 것을 권장합니다.

---

## 실험 결과 요약

아래 결과는 다음 명령으로 생성되었습니다.

```powershell
python experiments/run_all_experiments.py --security aead --trials 300 --deadline-ms 100 --drop-rates 0.0 0.05 0.1 0.2 0.3 0.4 0.5 0.6 0.7 0.8 --results-dir results
```

<!-- arqp-results-ko:start -->
| drop_rate | ARQP-v2 최종 손실 | UDP 최종 손실 | ARQP-v2 중요 데이터 전달률 | UDP 중요 데이터 전달률 | ARQP-v2 오버헤드 비율 |
| --------: | -----------------: | -------------: | ------------------------: | --------------------: | ---------------------: |
| 0.00 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 0.7235 |
| 0.05 | 0.0071 | 0.0521 | 1.0000 | 0.9358 | 0.7759 |
| 0.10 | 0.0167 | 0.0996 | 1.0000 | 0.8900 | 0.7867 |
| 0.20 | 0.0512 | 0.1929 | 1.0000 | 0.8025 | 0.8139 |
| 0.30 | 0.0904 | 0.2942 | 1.0000 | 0.7125 | 0.8263 |
| 0.40 | 0.1487 | 0.3917 | 0.9950 | 0.6175 | 0.8347 |
| 0.50 | 0.2167 | 0.4950 | 0.9692 | 0.5092 | 0.8410 |
| 0.60 | 0.3104 | 0.6017 | 0.9033 | 0.3958 | 0.8448 |
| 0.70 | 0.4417 | 0.7008 | 0.7742 | 0.3025 | 0.8470 |
| 0.80 | 0.6150 | 0.8058 | 0.5625 | 0.1992 | 0.8488 |
<!-- arqp-results-ko:end -->

요약하면, 시뮬레이션된 손실 환경에서 ARQP-v2는 plain UDP보다 최종 손실을 낮추고, 중요한 데이터의 전달률을 더 높게 유지합니다. 대신 FEC, NACK, retransmission, 보안 metadata로 인한 overhead가 발생하며 이 비용은 `overhead_ratio`로 측정됩니다.

---

## 주요 지표

| 지표 | 의미 |
| --- | --- |
| `true_final_loss_rate` | 실제 최종 DATA 손실률 |
| `critical_delivery_rate` | `R2_PROTECTED`, `R3_CRITICAL` 전달률 |
| `deadline_success_rate` | deadline 전에 도착한 DATA 비율 |
| `deadline_miss_rate` | 늦게 도착해 실시간 실패로 처리되는 DATA 비율 |
| `recovery_attempt_count` | 복구를 시도한 손실 DATA 수 |
| `recovery_success_count` | 복구에 성공한 DATA 수 |
| `recovery_success_rate` | 복구 성공률 |
| `overhead_ratio` | 전체 전송 바이트 중 protocol overhead 비율 |
| `average_delivery_latency_ms` | 평균 DATA 전달 지연 |
| `p95_delivery_latency_ms` | p95 DATA 전달 지연 |

deadline miss rate가 중요한 이유는 실시간 시스템에서는 늦게 도착한 패킷이 결국 도착했더라도 이미 쓸모없을 수 있기 때문입니다.

---

## 그래프 결과

대표 결과 파일:

```text
results/true_final_loss_rate.png
results/critical_delivery_rate.png
results/deadline_miss_rate.png
results/critical_deadline_success_rate.png
results/recovery_success_rate.png
results/overhead_ratio.png
results/presentation_summary.png
```

---

## 테스트

전체 테스트:

```powershell
python -m pytest
```

현재 기대 결과:

```text
118 passed
```

품질 게이트:

```powershell
python -m ruff check .
python -m mypy
python -m pytest
python -m compileall -q src tests examples experiments
python -m build
```

---

## 한계

* 연구용 프로토타입이며 production-ready transport가 아닙니다.
* `recv_many(max_packets=64)`는 수신 호출 비용과 상태 정리 횟수를 줄이는 **제한된 마이크로배치** API이며, Kafka/Flink 같은 분산 스트림 연산 엔진이 아닙니다.
* 현재 패킷 decode, 인증, FEC 복구는 연결별 이벤트 경로에서 동기식으로 수행됩니다. 대규모 다중 연결에서는 worker 분리, queue watermark, backpressure 측정이 추가로 필요합니다.
* `UDPTransport`는 수신 버퍼를 재사용하지만 애플리케이션 전달용 `bytes`를 생성합니다. 완전한 zero-copy 또는 SIMD FEC 연산은 아직 구현하지 않았습니다.
* 기본 `balanced` R2 FEC는 repair가 충분히 도착하면 그룹당 최대 두 개의 DATA shard를 복구할 수 있습니다.
* 선택형 `strong` FEC profile은 높은 손실 실험에서 R2 repair shard를 최대 세 개까지 생성할 수 있습니다.
* repair 수를 초과하는 연속 손실은 FEC만으로 완전 복구하기 어렵습니다.
* 기본 CSV 실험은 로컬 손실 시뮬레이션이며, Linux WAN/netem 측정은 `experiments/long_run_netem.py`로 별도 수행합니다.
* stable congestion controller는 우선순위 shed/pacing 결정을 제공하지만 production-grade congestion control은 아닙니다.
* QUIC DATAGRAM 통합, full Reed-Solomon/RaptorQ 스타일 FEC, 대규모 WAN 검증은 향후 과제입니다.

---

## 라이선스

MIT License.

Copyright (c) 2026 lLrich
