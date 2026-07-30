import os
import shutil
from dotenv import load_dotenv

load_dotenv()

_whisper_model = None
_FFMPEG_EXE = None
_WHISPER_AVAILABLE = False


def _init_whisper():
    global _whisper_model, _FFMPEG_EXE, _WHISPER_AVAILABLE
    if _WHISPER_AVAILABLE:
        return True
    try:
        import numpy as np
        from subprocess import run as _run, CalledProcessError
        import whisper
        import whisper.audio

        env = os.environ.get("FFMPEG_PATH")
        if env and os.path.isfile(env):
            ffmpeg = env
        else:
            ffmpeg = shutil.which("ffmpeg")
            if not ffmpeg:
                fallback = r"C:\ffmpeg\ffmpeg.exe"
                ffmpeg = fallback if os.path.isfile(fallback) else None

        if not ffmpeg:
            print("[ATLAS] STT: ffmpeg not found — voice transcription disabled")
            return False

        _FFMPEG_EXE = ffmpeg

        def _patched_load_audio(file: str, sr: int = whisper.audio.SAMPLE_RATE):
            cmd = [_FFMPEG_EXE, "-nostdin", "-threads", "0",
                   "-i", file, "-f", "s16le", "-ac", "1",
                   "-acodec", "pcm_s16le", "-ar", str(sr), "-"]
            try:
                out = _run(cmd, capture_output=True, check=True).stdout
            except CalledProcessError as e:
                raise RuntimeError(f"Failed to load audio: {e.stderr.decode()}") from e
            return np.frombuffer(out, np.int16).flatten().astype(np.float32) / 32768.0

        whisper.audio.load_audio = _patched_load_audio
        _whisper_model = whisper.load_model("small")
        _WHISPER_AVAILABLE = True
        return True
    except Exception as e:
        print(f"[ATLAS] STT: whisper unavailable — {e}")
        return False


def transcribe(audio_path: str) -> str:
    if not _init_whisper() or _whisper_model is None:
        raise RuntimeError("Voice transcription is not available on this deployment (whisper/ffmpeg not installed).")
    result = _whisper_model.transcribe(audio_path)
    return result["text"].strip()
