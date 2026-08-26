from __future__ import annotations

import argparse
import csv
import math
import subprocess
import sys
import wave
from dataclasses import dataclass
from pathlib import Path

import imageio_ffmpeg
from PIL import Image, ImageDraw, ImageFont

REPO = Path(__file__).resolve().parents[1]
VIDEO_DIR = Path(__file__).resolve().parent
GENERATED = VIDEO_DIR / ".generated"
SLIDES = GENERATED / "slides"
SEGMENTS = GENERATED / "segments"
AUDIO = GENERATED / "audio"
SUBMISSION = REPO / "submission"
WIDTH, HEIGHT = 1920, 1080
FPS = 30

BG = "#07111f"
PANEL = "#0e1c2f"
PANEL_2 = "#13243a"
TEXT = "#f6f8fc"
MUTED = "#a7b7cc"
CYAN = "#4ed8ff"
GREEN = "#59e391"
YELLOW = "#ffc857"
RED = "#ff6363"
LINE = "#253a55"


@dataclass(frozen=True)
class Scene:
    key: str
    title: str
    min_duration: float
    renderer: str


SCENES = [
    Scene("01-title", "ARQP-v2", 5.5, "title"),
    Scene("02-limits", "기존 스트림 처리 방식의 한계", 8.0, "limits"),
    Scene("03-pipeline", "ARQP-v2 스트림 처리 방식", 6.5, "pipeline"),
    Scene("04-loss", "실제 패킷 손실 주입", 4.5, "loss"),
    Scene("05-recovery", "선택적 복구 완료", 6.5, "recovery"),
    Scene("06-results", "재현 실험 결과", 8.0, "results"),
    Scene("07-boundaries", "현재 구현의 경계", 7.0, "boundaries"),
    Scene("08-conclusion", "결론", 7.0, "conclusion"),
]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Render the ARQP-v2 Korean competition video.")
    parser.add_argument(
        "--output",
        type=Path,
        default=SUBMISSION / "ARQP-v2-open-source-contest.mp4",
    )
    return parser.parse_args()


def font(size: int, *, bold: bool = False, mono: bool = False) -> ImageFont.FreeTypeFont:
    if mono:
        path = Path("C:/Windows/Fonts/consola.ttf")
    else:
        path = Path("C:/Windows/Fonts/malgunbd.ttf" if bold else "C:/Windows/Fonts/malgun.ttf")
    if not path.exists():
        return ImageFont.truetype("DejaVuSans.ttf", size)
    return ImageFont.truetype(str(path), size)


def canvas(scene_index: int, title: str) -> tuple[Image.Image, ImageDraw.ImageDraw]:
    image = Image.new("RGB", (WIDTH, HEIGHT), BG)
    draw = ImageDraw.Draw(image)
    draw.rounded_rectangle((70, 48, 585, 100), radius=26, fill=PANEL_2)
    draw.text((96, 58), "OPEN SOURCE DEVELOPER COMPETITION", font=font(24, bold=True), fill=CYAN)
    draw.text((70, 145), title, font=font(54, bold=True), fill=TEXT)
    draw.line((70, 225, 1850, 225), fill=LINE, width=2)
    for index in range(len(SCENES)):
        x = 1440 + index * 50
        color = CYAN if index == scene_index else LINE
        draw.ellipse((x, 71, x + 18, 89), fill=color)
    draw.text((70, 1020), "ARQP-v2 · MIT · v1.0.0rc1", font=font(24), fill=MUTED)
    draw.text((1740, 1020), f"{scene_index + 1:02d}/{len(SCENES):02d}", font=font(24, bold=True), fill=MUTED)
    return image, draw


def rounded_card(draw: ImageDraw.ImageDraw, box: tuple[int, int, int, int], *, outline: str = LINE) -> None:
    draw.rounded_rectangle(box, radius=28, fill=PANEL, outline=outline, width=3)


def fit_text(
    draw: ImageDraw.ImageDraw, text: str, max_width: int, size: int, *, bold: bool = False
) -> ImageFont.FreeTypeFont:
    current = size
    while current > 20:
        candidate = font(current, bold=bold)
        if draw.textbbox((0, 0), text, font=candidate)[2] <= max_width:
            return candidate
        current -= 2
    return font(20, bold=bold)


def draw_title() -> Image.Image:
    image, draw = canvas(0, "ARQP-v2")
    draw.text((80, 315), "중요한 패킷은 지키고,", font=font(78, bold=True), fill=TEXT)
    draw.text((80, 420), "낡은 패킷은 기다리지 않는다", font=font(78, bold=True), fill=CYAN)
    draw.text((84, 555), "우선순위 기반 실시간 UDP 선택 복구 프로토콜", font=font(38), fill=MUTED)
    rounded_card(draw, (80, 700, 1840, 900), outline=CYAN)
    draw.text((125, 742), "핵심 질문", font=font(28, bold=True), fill=CYAN)
    draw.text(
        (125, 800),
        "모든 패킷을 완전 신뢰성으로 처리하지 않고도 중요한 실시간 손실을 줄일 수 있는가?",
        font=fit_text(
            draw,
            "모든 패킷을 완전 신뢰성으로 처리하지 않고도 중요한 실시간 손실을 줄일 수 있는가?",
            1640,
            41,
            bold=True,
        ),
        fill=TEXT,
    )
    return image


def draw_limits() -> Image.Image:
    image, draw = canvas(1, "기존 스트림 처리 방식의 한계")
    cards = [
        ("plain UDP", "빠르지만", "중요한 상태가 손실되면\n복구 경로가 없다", RED),
        ("TCP ordered stream", "신뢰적이지만", "손실 구간 재전송 전까지\n뒤의 최신 상태도 대기", YELLOW),
        ("일괄 신뢰성 처리", "구분하지 못함", "패킷 중요도와\n'늦으면 무의미함'", MUTED),
    ]
    for index, (name, lead, detail, color) in enumerate(cards):
        x1 = 70 + index * 600
        x2 = x1 + 560
        rounded_card(draw, (x1, 290, x2, 855), outline=color)
        draw.rectangle((x1, 290, x2, 302), fill=color)
        draw.text((x1 + 38, 350), name, font=font(34, bold=True), fill=color)
        draw.text((x1 + 38, 455), lead, font=font(48, bold=True), fill=TEXT)
        draw.multiline_text((x1 + 38, 570), detail, font=font(34), fill=MUTED, spacing=20)
    draw.text(
        (72, 915),
        "실시간 스트림은 '도착 여부'뿐 아니라 중요도와 deadline을 함께 판단해야 합니다.",
        font=font(31, bold=True),
        fill=CYAN,
    )
    return image


def draw_pipeline() -> Image.Image:
    image, draw = canvas(2, "ARQP-v2 스트림 처리 방식")
    steps = [
        ("01", "우선순위 분류", "R3 · R2 · R1 · R0"),
        ("02", "마이크로배치", "recv_many ≤ 64"),
        ("03", "선택적 복구", "FEC + 지연 NACK"),
        ("04", "앱 전달", "복구 DATA 포함"),
    ]
    for index, (number, label, detail) in enumerate(steps):
        x1 = 72 + index * 445
        x2 = x1 + 370
        rounded_card(draw, (x1, 350, x2, 725), outline=CYAN if index in {0, 2} else LINE)
        draw.text((x1 + 32, 388), number, font=font(26, bold=True), fill=CYAN)
        draw.text((x1 + 32, 490), label, font=font(36, bold=True), fill=TEXT)
        draw.text((x1 + 32, 585), detail, font=fit_text(draw, detail, 305, 29), fill=MUTED)
        if index < len(steps) - 1:
            draw.line((x2 + 12, 537, x2 + 62, 537), fill=CYAN, width=6)
            draw.polygon([(x2 + 62, 522), (x2 + 88, 537), (x2 + 62, 552)], fill=CYAN)
    draw.text((75, 830), "datagram 경계 유지", font=font(36, bold=True), fill=GREEN)
    draw.text((460, 830), "·", font=font(36, bold=True), fill=MUTED)
    draw.text((510, 830), "오래된 데이터가 최신 데이터 전체를 막지 않음", font=font(36, bold=True), fill=TEXT)
    return image


def terminal_base(scene_index: int, title: str) -> tuple[Image.Image, ImageDraw.ImageDraw]:
    image, draw = canvas(scene_index, title)
    rounded_card(draw, (70, 285, 1850, 900), outline=LINE)
    draw.rounded_rectangle((70, 285, 1850, 355), radius=28, fill=PANEL_2)
    draw.rectangle((70, 327, 1850, 355), fill=PANEL_2)
    for index, color in enumerate((RED, YELLOW, GREEN)):
        x = 112 + index * 38
        draw.ellipse((x, 310, x + 18, 328), fill=color)
    draw.text((250, 302), "$ python contest_demo.py", font=font(27, mono=True), fill=MUTED)
    return image, draw


def packet(draw: ImageDraw.ImageDraw, x: int, y: int, seq: int, priority: str, color: str, status: str) -> None:
    draw.rounded_rectangle((x, y, x + 235, y + 145), radius=18, fill=PANEL_2, outline=color, width=3)
    draw.text((x + 22, y + 18), f"DATA {seq}", font=font(27, bold=True, mono=True), fill=color)
    draw.text((x + 22, y + 66), priority, font=font(22, mono=True), fill=MUTED)
    draw.text((x + 22, y + 105), status, font=font(20, bold=True), fill=color)


def draw_loss() -> Image.Image:
    image, draw = terminal_base(3, "실제 패킷 손실 주입")
    draw.text((118, 395), "8개 DATA 전송 · R2_PROTECTED seq=3을 실제로 폐기", font=font(33, bold=True), fill=TEXT)
    for index in range(6):
        seq = index + 1
        x = 118 + index * 275
        if seq == 3:
            packet(draw, x, 535, seq, "R2_PROTECTED", RED, "DROPPED")
            draw.line((x + 30, 550, x + 205, 660), fill=RED, width=8)
            draw.line((x + 205, 550, x + 30, 660), fill=RED, width=8)
        else:
            priority = "R2_PROTECTED" if seq % 2 else "R1_FRESH"
            packet(draw, x, 535, seq, priority, CYAN if seq % 2 else MUTED, "SENT")
    draw.text(
        (118, 760), "[LIVE] drop-test type=DATA seq=3 reason=manual", font=font(31, bold=True, mono=True), fill=RED
    )
    return image


def draw_recovery() -> Image.Image:
    image, draw = terminal_base(4, "선택적 복구 완료")
    events = [
        ("01", "FEC 복구", "다른 DATA + parity로 seq=3 재구성", GREEN),
        ("02", "NACK 취소", "불필요한 재전송 요청 제거", YELLOW),
        ("03", "앱 전달", "server-echo까지 정상 완료", CYAN),
    ]
    for index, (number, label, detail, color) in enumerate(events):
        y = 405 + index * 140
        draw.ellipse((120, y, 180, y + 60), fill=color)
        draw.text((137, y + 10), "✓", font=font(31, bold=True), fill=BG)
        draw.text((220, y - 2), number, font=font(24, bold=True, mono=True), fill=color)
        draw.text((290, y - 5), label, font=font(36, bold=True), fill=TEXT)
        draw.text((690, y + 2), detail, font=font(30), fill=MUTED)
    draw.rounded_rectangle((118, 800, 1800, 865), radius=16, fill="#102a25", outline=GREEN, width=2)
    draw.text(
        (150, 813),
        "PASS  recover-success → nack-cancel → received-recovered → server-echo",
        font=font(27, bold=True, mono=True),
        fill=GREEN,
    )
    return image


def load_result() -> dict[str, float]:
    with (REPO / "results" / "summary.csv").open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    row = min(rows, key=lambda item: abs(float(item["drop_rate"]) - 0.30))
    return {key: float(value) for key, value in row.items() if value not in {None, ""}}


def bar(draw: ImageDraw.ImageDraw, y: int, label: str, arqp: float, udp: float, *, lower_better: bool) -> None:
    draw.text((95, y), label, font=font(30, bold=True), fill=TEXT)
    x0, width = 480, 1190
    for offset, name, value, color in ((0, "ARQP-v2", arqp, GREEN), (80, "plain UDP", udp, RED)):
        yy = y + 70 + offset
        draw.text((280, yy + 3), name, font=font(25, bold=True), fill=color)
        draw.rounded_rectangle((x0, yy, x0 + width, yy + 48), radius=24, fill=PANEL_2)
        draw.rounded_rectangle((x0, yy, x0 + max(20, int(width * value)), yy + 48), radius=24, fill=color)
        draw.text((x0 + width + 30, yy - 3), f"{value:.1%}", font=font(31, bold=True, mono=True), fill=color)
    hint = "낮을수록 좋음" if lower_better else "높을수록 좋음"
    draw.text((95, y + 190), hint, font=font(22), fill=MUTED)


def draw_results() -> Image.Image:
    result = load_result()
    image, draw = canvas(5, "재현 실험 결과 · 30% simulated loss")
    bar(draw, 275, "실제 최종 손실률", result["arqp_final_loss_rate"], result["udp_final_loss_rate"], lower_better=True)
    bar(
        draw,
        525,
        "중요 데이터 전달률",
        result["arqp_critical_delivery_rate"],
        result["udp_critical_delivery_rate"],
        lower_better=False,
    )
    reduction = 1 - result["arqp_final_loss_rate"] / result["udp_final_loss_rate"]
    draw.text((95, 835), f"UDP 대비 최종 손실 {reduction:.1%} 감소", font=font(51, bold=True), fill=GREEN)
    draw.text(
        (1070, 850),
        f"비용: 소형 payload 기준 overhead {result['arqp_overhead_ratio']:.1%}",
        font=font(27, bold=True),
        fill=YELLOW,
    )
    draw.text(
        (95, 930), "300 trials · 100 ms deadline · source: results/summary.csv", font=font(25, mono=True), fill=MUTED
    )
    return image


def draw_boundaries() -> Image.Image:
    image, draw = canvas(6, "현재 구현의 경계와 다음 단계")
    columns = [
        (
            70,
            "현재",
            RED,
            ["연결별 동기식 마이크로배치", "앱 전달 시 bytes 복사", "로컬 시뮬레이션 중심 평가"],
        ),
        (
            975,
            "다음 단계",
            GREEN,
            ["worker 분리 + queue watermark", "zero-copy + SIMD FEC", "다중 연결 WAN 부하 검증"],
        ),
    ]
    for x, heading, color, lines in columns:
        rounded_card(draw, (x, 300, x + 865, 865), outline=color)
        draw.text((x + 45, 345), heading, font=font(42, bold=True), fill=color)
        for index, line in enumerate(lines):
            y = 470 + index * 115
            draw.ellipse((x + 50, y + 8, x + 72, y + 30), fill=color)
            draw.text((x + 100, y), line, font=font(31, bold=True), fill=TEXT)
    draw.text(
        (72, 915), "분산 스트림 엔진이 아닌, 검증 가능한 전송 계층 연구 프로토타입", font=font(33, bold=True), fill=CYAN
    )
    return image


def draw_conclusion() -> Image.Image:
    image, draw = canvas(7, "결론")
    draw.text((80, 300), "선택적 복구로", font=font(72, bold=True), fill=TEXT)
    draw.text((80, 400), "실시간 스트림의 균형을 다시 설계", font=font(72, bold=True), fill=CYAN)
    stats = [
        ("69.3% ↓", "UDP 대비 최종 손실", GREEN),
        ("100.0%", "중요 데이터 전달률", CYAN),
        ("DEMO PASS", "실제 손실·복구 검증", YELLOW),
    ]
    for index, (value, label, color) in enumerate(stats):
        x1 = 80 + index * 590
        rounded_card(draw, (x1, 610, x1 + 550, 850), outline=color)
        draw.text((x1 + 35, 655), value, font=fit_text(draw, value, 480, 54, bold=True), fill=color)
        draw.text((x1 + 35, 765), label, font=font(27, bold=True), fill=TEXT)
    draw.text(
        (82, 915), "장점 · 비용 · 한계를 모두 공개하는 오픈소스 연구 프로토타입", font=font(32, bold=True), fill=MUTED
    )
    return image


RENDERERS = {
    "title": draw_title,
    "limits": draw_limits,
    "pipeline": draw_pipeline,
    "loss": draw_loss,
    "recovery": draw_recovery,
    "results": draw_results,
    "boundaries": draw_boundaries,
    "conclusion": draw_conclusion,
}


def verify_demo() -> str:
    result = subprocess.run(
        [sys.executable, str(REPO / "contest_demo.py"), "--no-color", "--no-pause"],
        cwd=REPO,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
        check=False,
    )
    if result.returncode != 0 or "DEMO PASS" not in result.stdout:
        raise RuntimeError(f"live demo verification failed:\n{result.stdout}\n{result.stderr}")
    return result.stdout


def wav_duration(path: Path) -> float:
    with wave.open(str(path), "rb") as handle:
        return handle.getnframes() / handle.getframerate()


def run(command: list[str]) -> None:
    result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
    if result.returncode != 0:
        raise RuntimeError(f"command failed ({result.returncode}):\n{' '.join(command)}\n{result.stderr}")


def render_segment(ffmpeg: str, image_path: Path, audio_path: Path, output_path: Path, duration: float) -> None:
    fade_out = max(0.0, duration - 0.35)
    run(
        [
            ffmpeg,
            "-y",
            "-loop",
            "1",
            "-framerate",
            str(FPS),
            "-i",
            str(image_path),
            "-i",
            str(audio_path),
            "-t",
            f"{duration:.3f}",
            "-vf",
            f"fade=t=in:st=0:d=0.25,fade=t=out:st={fade_out:.3f}:d=0.35,format=yuv420p",
            "-af",
            f"apad=pad_dur={duration:.3f},afade=t=out:st={fade_out:.3f}:d=0.35",
            "-r",
            str(FPS),
            "-c:v",
            "libx264",
            "-preset",
            "veryfast",
            "-crf",
            "18",
            "-pix_fmt",
            "yuv420p",
            "-c:a",
            "aac",
            "-b:a",
            "160k",
            "-ar",
            "48000",
            "-ac",
            "2",
            str(output_path),
        ]
    )


def render_preview(slide_paths: list[Path], output: Path) -> None:
    sheet = Image.new("RGB", (1600, 900), BG)
    draw = ImageDraw.Draw(sheet)
    for index, path in enumerate(slide_paths):
        thumb = Image.open(path).convert("RGB")
        thumb = thumb.resize((380, 214), Image.Resampling.LANCZOS)
        x = 10 + (index % 4) * 395
        y = 55 + (index // 4) * 420
        sheet.paste(thumb, (x, y))
        draw.text((x + 10, y + 235), f"{index + 1:02d}  {SCENES[index].title}", font=font(19, bold=True), fill=TEXT)
    sheet.save(output)


def main() -> int:
    args = parse_args()
    for directory in (SLIDES, SEGMENTS, AUDIO, SUBMISSION, args.output.parent):
        directory.mkdir(parents=True, exist_ok=True)

    print("Verifying live protocol evidence...", flush=True)
    evidence = verify_demo()
    (SUBMISSION / "video-evidence.txt").write_text(evidence, encoding="utf-8")

    ffmpeg = imageio_ffmpeg.get_ffmpeg_exe()
    slide_paths: list[Path] = []
    segment_paths: list[Path] = []
    durations: list[float] = []
    for index, scene in enumerate(SCENES):
        print(f"Rendering {index + 1}/{len(SCENES)}: {scene.title}", flush=True)
        image_path = SLIDES / f"{scene.key}.png"
        audio_path = AUDIO / f"{scene.key}.wav"
        if not audio_path.exists():
            raise FileNotFoundError(f"missing voiceover: {audio_path}; run create_voiceover.ps1 first")
        RENDERERS[scene.renderer]().save(image_path)
        duration = max(scene.min_duration, math.ceil((wav_duration(audio_path) + 0.8) * 10) / 10)
        segment_path = SEGMENTS / f"{scene.key}.mp4"
        render_segment(ffmpeg, image_path, audio_path, segment_path, duration)
        slide_paths.append(image_path)
        segment_paths.append(segment_path)
        durations.append(duration)

    concat_path = GENERATED / "concat.txt"
    concat_path.write_text("".join(f"file '{path.as_posix()}'\n" for path in segment_paths), encoding="utf-8")
    run(
        [
            ffmpeg,
            "-y",
            "-f",
            "concat",
            "-safe",
            "0",
            "-i",
            str(concat_path),
            "-c",
            "copy",
            "-movflags",
            "+faststart",
            str(args.output),
        ]
    )
    render_preview(slide_paths, SUBMISSION / "ARQP-v2-video-preview.png")
    print(f"Created {args.output} ({sum(durations):.1f}s)", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
