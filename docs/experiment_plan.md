# Experiment Plan

## 연구 질문

ARQP-v2는 TCP/UDP 대비 실시간 서버 환경에서 중요 패킷 도착률을 더 효율적으로 높일 수 있는가?

## 비교 대상

1. TCP baseline
2. UDP baseline
3. ARQP-v2

## 실험 조건

- loss 0%, 1%, 3%, 5%, 10%, 15%
- delay 20ms, 50ms, 100ms
- jitter 5ms, 20ms, 50ms

## 핵심 지표

- average RTT
- p95 RTT
- p99 RTT
- jitter
- critical delivery rate
- stale packet rate
- recovery success rate
- overhead ratio
- retransmission count

## 핵심 주장 후보

ARQP-v2는 전체 패킷의 완전 신뢰성을 목표로 하지 않고, 중요도와 deadline을 기준으로 복구 대상을 제한한다. 그 결과 실시간 서버 환경에서 오버헤드 대비 중요 패킷 도착률을 개선할 수 있다.
