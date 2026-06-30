# ARQP-v2

[English](README.md) | [한국어](README.ko.md)

ARQP-v2는 UDP 위에서 동작하는 실험용 신뢰성 전송 프로토콜입니다. 목표는 TCP처럼 모든 패킷을 같은 방식으로 보장하는 것이 아니라, 실시간 애플리케이션에서 중요한 데이터만 선택적으로 보호해 UDP 대비 확연히 낮은 최종 손실률을 만드는 것입니다.

이 저장소에는 ARQP-v2 구현, UDP/TCP baseline, 손실 실험, burst 손실 모델, traffic mix 실험, 결과 CSV, 그래프 생성 스크립트, 테스트가 포함되어 있습니다.

## 현재 상태

ARQP-v2는 프로토타입입니다. 실제 네트워크 배포용 라이브러리라기보다 아래 질문을 검증하기 위한 연구/실험 코드입니다.

* UDP처럼 낮은 지연을 유지할 수 있는가
* 중요한 메시지에만 선택적으로 신뢰성을 줄 수 있는가
* NACK 재전송과 FEC를 함께 사용해 UDP보다 최종 손실을 줄일 수 있는가
* 보호 비용이 오버헤드와 지연으로 얼마나 나타나는가

현재 실험 결과의 정확한 수치는 `results/summary.csv`에서 생성된 표를 기준으로 확인합니다.

## 문제

순수 UDP는 지연이 낮지만 손실을 복구하지 않습니다. 반대로 TCP는 전송 보장은 강하지만 모든 바이트를 순서대로 복구하므로, 일부 손실이 전체 스트림 지연으로 번질 수 있습니다.

ARQP-v2는 이 사이를 겨냥합니다.

* 덜 중요한 데이터는 UDP처럼 빠르게 보냅니다.
* 중요한 데이터는 NACK 재전송과 FEC로 추가 보호합니다.
* 우선순위별 정책으로 손실률, 오버헤드, 지연의 균형을 조절합니다.

## 설계 목표

| 목표 | 설명 |
| --- | --- |
| 낮은 지연 | UDP 기반 전송을 유지하고, 복구는 필요한 데이터에만 적용합니다. |
| 선택적 신뢰성 | `R0`, `R1`, `R2`, `R3` 우선순위로 보호 수준을 분리합니다. |
| UDP 대비 명확한 개선 | 최종 손실률과 중요 데이터 전달률을 UDP baseline과 같은 조건에서 비교합니다. |
| 측정 가능한 비용 | FEC, ACK/NACK, 재전송 비용을 오버헤드 지표로 분리합니다. |
| 재현 가능한 실험 | random loss, burst loss, traffic mix 실험을 CSV와 그래프로 남깁니다. |

## TCP / UDP / ARQP-v2 비교

### UDP Baseline

UDP baseline은 같은 payload와 같은 손실 모델을 사용하지만 복구를 하지 않습니다. 따라서 raw loss와 final loss가 거의 그대로 연결됩니다.

### TCP Baseline

TCP baseline은 단순화된 추정 모델입니다. 전송 성공률은 높지만 재전송과 head-of-line blocking 비용을 지연 추정치에 반영합니다.

### ARQP-v2

ARQP-v2는 UDP 위에 아래 기능을 추가합니다.

* sequence number와 packet type
* 우선순위 기반 reliability policy
* HMAC 또는 AEAD 인증/암호화
* ACK/NACK 기반 손실 감지와 재전송
* R2 보호 데이터용 FEC repair shard
* FEC 복구 실패 시 NACK fallback
* data/control/overhead metrics
* `--jobs` 기반 drop-rate 병렬 실험 실행

## 핵심 기능

* UDP 기반 프로토타입 전송 계층
* `R0_UNRELIABLE`, `R1_ACK_ONLY`, `R2_PROTECTED`, `R3_CRITICAL` 우선순위
* R2 데이터용 weighted parity FEC
* 적응형 FEC 정책: 기본 `k=4`, 손실률 추정에 따라 `m=1..2`
* FEC repair payload v2 sequence metadata
* 여러 shard 손실에 대한 FEC 복구
* FEC가 부족할 때 pending NACK 기반 재전송
* HMAC 인증 모드
* AEAD 암호화 모드
* random loss와 burst loss 실험
* traffic mix 실험
* 평균 지연과 p95 지연 측정
* UDP/TCP baseline 비교

## 프로토콜 흐름

### 일반 DATA 흐름

```text
sender
  -> DATA(seq, priority, payload)
receiver
  -> validates auth
  -> stores delivered DATA
  -> sends ACK for reliable priorities
```

### R2 손실 복구 흐름

```text
receiver detects missing sequence
  -> waits for FEC repair shard
  -> tries FEC recovery
  -> sends NACK if FEC cannot recover
sender
  -> retransmits requested DATA when available
```

### FEC 복구 흐름

```text
R2 data group
  data shards:   D0 D1 D2 D3
  repair shards: P0 P1

receiver has enough data/repair shards
  -> solves missing shard payloads
  -> restores missing DATA packets
```

## 설치

```bash
python -m venv .venv
.venv\Scripts\activate
python -m pip install -e .[dev]
```

PowerShell에서 실행하는 경우:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .[dev]
```

## 로컬 데모

서버:

```bash
python examples/server.py --host 127.0.0.1 --port 9999 --security hmac
```

클라이언트:

```bash
python examples/client.py --host 127.0.0.1 --port 9999 --security hmac
```

AEAD 모드:

```bash
set ARQP_SHARED_KEY=0123456789abcdef0123456789abcdef
python examples/server.py --security aead
python examples/client.py --security aead
```

## AEAD 모드

AEAD 모드는 `ChaCha20Poly1305`를 사용합니다. `ARQP_SHARED_KEY`는 32바이트 key를 hex 또는 UTF-8 문자열로 제공합니다.

```bash
set ARQP_SHARED_KEY=0123456789abcdef0123456789abcdef
python examples/client.py --security aead
```

nonce는 각 암호화 호출마다 생성되며 sequence number와 프로세스 로컬 카운터를 함께 사용합니다.

## 실험 실행

기본 random loss 실험:

```bash
python experiments/run_all_experiments.py --security aead --trials 300 --deadline-ms 100 --drop-rates 0.0 0.05 0.1 0.2 0.3 0.4 0.5 0.6 0.7 0.8 --results-dir results
```

burst loss 실험:

```bash
python experiments/run_all_experiments.py --security hmac --trials 300 --deadline-ms 100 --drop-rates 0.0 0.05 0.1 0.2 0.3 0.4 0.5 0.6 0.7 0.8 --loss-model burst --results-dir results/burst
```

traffic mix 실험:

```bash
python experiments/traffic_mix_experiment.py --security hmac --trials 50 --drop-rates 0.1 0.2 0.3 --r2-ratios 0.25 0.5 0.75
```

README 결과 표 갱신:

```bash
python experiments/update_readme_results.py --readme README.md --summary results/summary.csv --language en
python experiments/update_readme_results.py --readme README.ko.md --summary results/summary.csv --language ko
```

그래프 생성:

```bash
python experiments/plot_results.py --results-dir results
```

생성되는 주요 결과 파일:

```text
results/arqp_results.csv
results/udp_results.csv
results/tcp_results.csv
results/summary.csv
results/burst/summary.csv
results/traffic_mix_results.csv
results/final_loss_rate.png
results/true_final_loss_rate.png
results/critical_delivery_rate.png
results/deadline_miss_rate.png
results/critical_deadline_success_rate.png
results/recovery_success_rate.png
results/overhead_ratio.png
results/recovery_success.png
results/presentation_summary.png
```

## 실험 요약

아래 표는 다음 명령으로 생성한 `results/summary.csv` 기준입니다.

```bash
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

## 결과 해석

위 표는 `results/summary.csv`에서 자동 생성된 값을 기준으로 합니다. 정확한 수치는 CSV와 표를 기준으로 확인합니다.

중요 데이터 전달률과 deadline miss rate는 UDP/TCP-like baseline과 비교하는 핵심 지표입니다.

비용은 오버헤드와 지연에 나타납니다. ARQP-v2는 ACK/NACK, FEC repair, 재전송 때문에 UDP보다 오버헤드가 높습니다. 정확한 수치는 `results/summary.csv`와 생성된 그래프를 기준으로 확인합니다.

따라서 ARQP-v2는 "모든 패킷을 가장 빠르게 보내는" 설계가 아니라 "중요한 패킷의 최종 전달률을 UDP보다 확실히 높이는" 설계입니다.

## 그래프

`experiments/plot_results.py` 실행 후 아래 그래프가 생성됩니다.

* `results/final_loss_rate.png`
* `results/true_final_loss_rate.png`
* `results/critical_delivery_rate.png`
* `results/deadline_miss_rate.png`
* `results/critical_deadline_success_rate.png`
* `results/recovery_success_rate.png`
* `results/overhead_ratio.png`
* `results/presentation_summary.png`
* `results/recovery_success.png`

## 제한 사항

* 현재 코드는 연구/실험용 프로토타입입니다.
* 실험은 로컬 packet loss simulation 기반입니다.
* TCP baseline은 실제 kernel TCP stack 측정이 아니라 단순화된 추정 모델입니다.
* congestion control, path MTU discovery, NAT traversal은 구현하지 않았습니다.
* FEC 정책은 단순 adaptive heuristic입니다.
* production-grade replay protection과 key rotation은 포함하지 않았습니다.

## 폴더 구조

```text
src/arqp/
  connection.py
  fec.py
  fec_manager.py
  metrics.py
  packet.py
  security.py

experiments/
  common.py
  run_all_experiments.py
  run_loss_experiment.py
  udp_baseline.py
  tcp_baseline.py
  traffic_mix_experiment.py
  update_readme_results.py
  plot_results.py

tests/
results/
```

## 테스트

```bash
pytest
```

현재 기대 결과:

```text
105 passed
```

## 재현 체크리스트

* `pytest` 통과
* random loss `run_all_experiments.py` 실행
* burst loss `run_all_experiments.py` 실행
* traffic mix 실험 실행
* README 결과 표 갱신
* 그래프 재생성

## 라이선스

이 프로젝트는 MIT 라이선스로 배포됩니다.

자세한 내용은 [LICENSE](LICENSE)를 참고하세요.
