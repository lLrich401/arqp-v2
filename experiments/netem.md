# Linux netem 실험 명령어

네트워크 손실/지연을 일부러 만들어 ARQP-v2를 실험한다.

## 손실 5%, 지연 50ms, 지터 10ms

```bash
sudo tc qdisc add dev eth0 root netem loss 5% delay 50ms 10ms
```

## 손실 10%

```bash
sudo tc qdisc change dev eth0 root netem loss 10% delay 80ms 20ms
```

## 설정 제거

```bash
sudo tc qdisc del dev eth0 root
```

## 주의

WSL에서는 netem 제어가 제한될 수 있다. 가능하면 Linux VM 2개를 두고 실험하는 것이 좋다.
