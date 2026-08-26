$ErrorActionPreference = 'Stop'

$generatedDir = Join-Path $PSScriptRoot '.generated\audio'
New-Item -ItemType Directory -Force -Path $generatedDir | Out-Null

Add-Type -AssemblyName System.Speech
$synth = New-Object System.Speech.Synthesis.SpeechSynthesizer
$voice = $synth.GetInstalledVoices() |
  Where-Object { $_.VoiceInfo.Culture.Name -eq 'ko-KR' } |
  Select-Object -First 1
if ($voice) {
  $synth.SelectVoice($voice.VoiceInfo.Name)
}
$synth.Rate = 9
$synth.Volume = 95

$scenes = @(
  [PSCustomObject]@{
    File = '01-title.wav'
    Text = '에이 알 큐 피 버전 투는 중요한 실시간 패킷만 선택 복구하는 오픈소스 유디피 전송 연구입니다.'
  },
  [PSCustomObject]@{
    File = '02-limits.wav'
    Text = '유디피는 손실 복구가 없고, 티씨피 순서 스트림은 재전송 동안 최신 상태도 지연됩니다. 일괄 신뢰성은 중요도와 유효 시간을 구분하지 못합니다.'
  },
  [PSCustomObject]@{
    File = '03-pipeline.wav'
    Text = '에이 알 큐 피는 우선순위를 분류하고, 최대 예순네 개씩 처리합니다. 중요한 패킷에만 에프 이 씨와 지연 낵을 적용합니다.'
  },
  [PSCustomObject]@{
    File = '04-loss.wav'
    Text = '실제 통신에서 보호 패킷인 데이터 시퀀스 삼 번을 버립니다.'
  },
  [PSCustomObject]@{
    File = '05-recovery.wav'
    Text = '다른 데이터와 패리티로 삼 번을 복구하고, 낵을 취소한 뒤 애플리케이션 에코까지 전달합니다.'
  },
  [PSCustomObject]@{
    File = '06-results.wav'
    Text = '삼십 퍼센트 손실에서 최종 손실은 유디피 이십구 점 사 퍼센트에서 구 점 영 퍼센트로 줄고, 중요 전달률은 백 퍼센트입니다. 비용도 함께 공개합니다.'
  },
  [PSCustomObject]@{
    File = '07-boundaries.wav'
    Text = '현재는 연결별 동기 마이크로 배치입니다. 다음은 워커 분리, 큐 워터마크, 제로 카피, 그리고 광역망 검증입니다.'
  },
  [PSCustomObject]@{
    File = '08-conclusion.wav'
    Text = '에이 알 큐 피 버전 투는 중요한 실시간 데이터만 먼저 복구합니다. 장점과 비용, 한계를 공개하는 오픈소스 연구 프로토타입입니다.'
  }
)

try {
  foreach ($scene in $scenes) {
    $path = Join-Path $generatedDir $scene.File
    Remove-Item -LiteralPath $path -ErrorAction SilentlyContinue
    $synth.SetOutputToWaveFile($path)
    $synth.Speak($scene.Text)
  }
}
finally {
  $synth.Dispose()
}

Get-ChildItem -LiteralPath $generatedDir -Filter '*.wav' |
  Select-Object Name, Length
