"""
Steqanoqrafiya funksiyaları: şəkil, səs (WAV) və video üçün LSB üsulu.

Hər üç növdə gizlədilən məlumatın formatı eynidir:
    MAGIC (4 bayt) + UZUNLUQ (4 bayt, big-endian) + MESAJ (UTF-8 baytlar)

MAGIC sayəsində "bu faylda mesaj var, ya yox?" sualına etibarlı cavab veririk,
UZUNLUQ sayəsində isə mesajın harada bitdiyini dəqiq bilirik (zibil oxumuruq).
"""

import struct
import wave

import cv2
import numpy as np
from PIL import Image

MAGIC = b"STG1"
HEADER_SIZE = len(MAGIC) + 4  # 8 bayt = 64 bit
MAX_MESSAGE_BYTES = 1_000_000  # 1 MB: absurd uzunluqlara qarşı qoruma


class StegoError(Exception):
    """İstifadəçiyə göstərilə bilən, gözlənilən xətalar üçün."""


# ---------------------------------------------------------------- köməkçilər

def _build_payload(message: str) -> np.ndarray:
    """Mesajı başlıqla birlikdə bit massivinə çevirir (0/1 dəyərli uint8)."""
    data = message.encode("utf-8")
    if not data:
        raise StegoError("Mesaj boş ola bilməz.")
    if len(data) > MAX_MESSAGE_BYTES:
        raise StegoError("Mesaj çox uzundur.")
    payload = MAGIC + struct.pack(">I", len(data)) + data
    return np.unpackbits(np.frombuffer(payload, dtype=np.uint8))


def _parse_header(header_bits: np.ndarray) -> int:
    """İlk 64 biti yoxlayır və mesajın bayt uzunluğunu qaytarır."""
    header = np.packbits(header_bits).tobytes()
    if header[:4] != MAGIC:
        raise StegoError("Bu faylda gizli mesaj tapılmadı.")
    (length,) = struct.unpack(">I", header[4:8])
    if length == 0 or length > MAX_MESSAGE_BYTES:
        raise StegoError("Bu faylda gizli mesaj tapılmadı.")
    return length


def _decode(message_bits: np.ndarray) -> str:
    try:
        return np.packbits(message_bits).tobytes().decode("utf-8")
    except UnicodeDecodeError:
        raise StegoError("Mesaj zədələnib (fayl sıxılmış və ya dəyişdirilmiş ola bilər).")


def _embed(carrier: np.ndarray, bits: np.ndarray) -> None:
    """carrier massivinin ilk len(bits) elementinin ən kiçik bitini dəyişir (yerində)."""
    n = len(bits)
    carrier[:n] = (carrier[:n] & 0xFE) | bits


def _extract(carrier: np.ndarray, start: int, count: int) -> np.ndarray:
    return carrier[start:start + count] & 1


# ---------------------------------------------------------------- şəkil

def image_hide(src_path: str, dst_path: str, message: str) -> None:
    """Nəticə HƏMİŞƏ PNG olmalıdır: JPEG itkilidir və LSB bitlərini məhv edir."""
    bits = _build_payload(message)
    with Image.open(src_path) as img:
        img = img.convert("RGB")
        pixels = np.array(img, dtype=np.uint8)
    flat = pixels.reshape(-1)
    if len(bits) > flat.size:
        max_chars = flat.size // 8 - HEADER_SIZE
        raise StegoError(f"Mesaj şəkil üçün çox uzundur (maksimum ~{max_chars} bayt).")
    _embed(flat, bits)
    Image.fromarray(pixels, "RGB").save(dst_path, format="PNG")


def image_reveal(src_path: str) -> str:
    with Image.open(src_path) as img:
        flat = np.array(img.convert("RGB"), dtype=np.uint8).reshape(-1)
    if flat.size < HEADER_SIZE * 8:
        raise StegoError("Bu faylda gizli mesaj tapılmadı.")
    length = _parse_header(_extract(flat, 0, HEADER_SIZE * 8))
    needed = length * 8
    if HEADER_SIZE * 8 + needed > flat.size:
        raise StegoError("Bu faylda gizli mesaj tapılmadı.")
    return _decode(_extract(flat, HEADER_SIZE * 8, needed))


# ---------------------------------------------------------------- səs (WAV)

def _wav_lsb_view(raw: bytearray, sample_width: int) -> np.ndarray:
    """
    WAV nümunələri little-endian-dır, yəni hər nümunənin ən kiçik baytı birincidir.
    Hər sample_width baytdan birincisini götürürük: 8, 16, 24 və 32 bit üçün işləyir.
    Qaytarılan massiv raw-a baxışdır (view), dəyişiklik birbaşa raw-a yazılır.
    """
    return np.frombuffer(raw, dtype=np.uint8)[::sample_width]


def audio_hide(src_path: str, dst_path: str, message: str) -> None:
    bits = _build_payload(message)
    try:
        with wave.open(src_path, "rb") as audio:
            params = audio.getparams()
            raw = bytearray(audio.readframes(params.nframes))
    except (wave.Error, EOFError):
        raise StegoError("WAV faylı oxuna bilmədi (yalnız sıxılmamış PCM WAV dəstəklənir).")

    carrier = _wav_lsb_view(raw, params.sampwidth)
    if len(bits) > carrier.size:
        raise StegoError(f"Mesaj səs faylı üçün çox uzundur (maksimum ~{carrier.size // 8 - HEADER_SIZE} bayt).")
    _embed(carrier, bits)

    with wave.open(dst_path, "wb") as out:
        out.setparams(params)
        out.writeframes(bytes(raw))


def audio_reveal(src_path: str) -> str:
    try:
        with wave.open(src_path, "rb") as audio:
            params = audio.getparams()
            raw = bytearray(audio.readframes(params.nframes))
    except (wave.Error, EOFError):
        raise StegoError("WAV faylı oxuna bilmədi.")

    carrier = _wav_lsb_view(raw, params.sampwidth)
    if carrier.size < HEADER_SIZE * 8:
        raise StegoError("Bu faylda gizli mesaj tapılmadı.")
    length = _parse_header(_extract(carrier, 0, HEADER_SIZE * 8))
    needed = length * 8
    if HEADER_SIZE * 8 + needed > carrier.size:
        raise StegoError("Bu faylda gizli mesaj tapılmadı.")
    return _decode(_extract(carrier, HEADER_SIZE * 8, needed))


# ---------------------------------------------------------------- video

# İtkisiz (lossless) codec-lər. XVID/H.264 kimi itkili codec-lər LSB-ni məhv edir.
LOSSLESS_CODECS = ("FFV1", "HFYU")


def _open_lossless_writer(path: str, fps: float, size: tuple) -> cv2.VideoWriter:
    for codec in LOSSLESS_CODECS:
        writer = cv2.VideoWriter(path, cv2.VideoWriter_fourcc(*codec), fps, size)
        if writer.isOpened():
            return writer
        writer.release()
    raise StegoError("Serverdə itkisiz video codec-i (FFV1/HFYU) tapılmadı.")


def video_hide(src_path: str, dst_path: str, message: str) -> None:
    """
    Nəticə .avi faylıdır (FFV1 codec). Qeyd: OpenCV səs trekini köçürmür,
    ona görə çıxış videosu səssiz olacaq.
    """
    bits = _build_payload(message)
    cap = cv2.VideoCapture(src_path)
    if not cap.isOpened():
        raise StegoError("Video faylı açıla bilmədi.")
    writer = None
    try:
        fps = cap.get(cv2.CAP_PROP_FPS) or 25.0
        width = int(cap.get(cv2.CAP_PROP_FRAME_WIDTH))
        height = int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT))
        writer = _open_lossless_writer(dst_path, fps, (width, height))

        pos = 0  # neçə bit artıq yazılıb
        while True:
            ok, frame = cap.read()
            if not ok:
                break
            if pos < len(bits):
                flat = frame.reshape(-1)
                chunk = bits[pos:pos + flat.size]
                _embed(flat, chunk)
                pos += len(chunk)
            writer.write(frame)

        if pos < len(bits):
            raise StegoError("Mesaj video üçün çox uzundur.")
    finally:
        cap.release()
        if writer is not None:
            writer.release()


def video_reveal(src_path: str) -> str:
    cap = cv2.VideoCapture(src_path)
    if not cap.isOpened():
        raise StegoError("Video faylı açıla bilmədi.")
    try:
        collected = []
        have = 0
        needed = HEADER_SIZE * 8  # əvvəlcə yalnız başlığı oxuyuruq
        length = None
        while have < needed:
            ok, frame = cap.read()
            if not ok:
                raise StegoError("Bu videoda gizli mesaj tapılmadı.")
            flat = frame.reshape(-1)
            take = min(flat.size, needed - have)
            collected.append(flat[:take] & 1)
            have += take
            if length is None and have >= HEADER_SIZE * 8:
                all_bits = np.concatenate(collected)
                length = _parse_header(all_bits[:HEADER_SIZE * 8])
                needed = (HEADER_SIZE + length) * 8
                # Eyni kadrın qalan hissəsini də oxuyuruq (köhnə koddakı bug burada idi)
                extra = min(flat.size - take, needed - have)
                if extra > 0:
                    collected.append(flat[take:take + extra] & 1)
                    have += extra
        all_bits = np.concatenate(collected)
        return _decode(all_bits[HEADER_SIZE * 8:needed])
    finally:
        cap.release()
