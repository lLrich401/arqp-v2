$ErrorActionPreference = 'Stop'

$repo = Split-Path -Parent $PSScriptRoot
$venvPython = Join-Path $repo '.venv\Scripts\python.exe'
$python = if (Test-Path -LiteralPath $venvPython) { $venvPython } else { 'python' }

& $python -c 'import PIL, imageio_ffmpeg' 2>$null
if ($LASTEXITCODE -ne 0) {
  Write-Host 'Installing the optional video renderer dependencies...'
  & $python -m pip install -e "${repo}[video]"
}

Write-Host '[1/3] Creating Korean voiceover...'
& powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'create_voiceover.ps1')

Write-Host '[2/3] Verifying the live recovery demo and rendering scenes...'
& $python (Join-Path $PSScriptRoot 'render_submission_video.py')

Write-Host '[3/3] Submission video ready.'
Get-Item -LiteralPath (Join-Path $repo 'submission\ARQP-v2-open-source-contest.mp4') |
  Select-Object FullName, Length, LastWriteTime
