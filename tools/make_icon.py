"""Render assets/auth-sentinel.ico and assets/auth-sentinel.png.

Generates a security shield with biometric lock motif in the signature dark palette:
#0d1117 (dark background), #21262d (card outline), #3fb950 (secure green) & #58a6ff (cyan accent).
"""
import io
import struct
from pathlib import Path

from PIL import Image, ImageDraw

SIZES = (16, 24, 32, 48, 64, 128, 256)
ASSETS = Path(__file__).resolve().parent.parent / "assets"
ICO_OUT = ASSETS / "auth-sentinel.ico"
PNG_OUT = ASSETS / "auth-sentinel.png"

BG = (13, 17, 23, 255)         # #0d1117
CARD_BG = (22, 27, 34, 255)    # #161b22
BORDER = (48, 54, 61, 255)     # #30363d
CYAN = (88, 166, 255, 255)     # #58a6ff
GREEN = (63, 185, 80, 255)     # #3fb950
PURPLE = (188, 140, 255, 255)  # #bc8cff
WHITE = (240, 246, 252, 255)


def render(size: int) -> Image.Image:
    s = 1024
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)

    # Base rounded dark badge
    d.rounded_rectangle((40, 40, s - 40, s - 40), radius=220, fill=CARD_BG, outline=BORDER, width=20)

    # Outer Shield Polygon
    shield_pts = [
        (512, 160),
        (820, 270),
        (820, 560),
        (512, 850),
        (204, 560),
        (204, 270),
    ]
    d.polygon(shield_pts, fill=(28, 33, 40, 255), outline=CYAN, width=24)

    # Padlock Shackle
    # Upper arch of shackle: x in [400, 624], y in [310, 490]
    d.arc([400, 310, 624, 540], 180, 360, fill=WHITE, width=44)
    # Shackle vertical legs
    d.line([(400, 425), (400, 510)], fill=WHITE, width=44)
    d.line([(624, 425), (624, 510)], fill=WHITE, width=44)

    # Lock Body (Rounded Rectangle in Vibrant Green)
    d.rounded_rectangle((352, 490, 672, 740), radius=50, fill=GREEN, outline=WHITE, width=12)

    # Keyhole / Biometric Center Dot
    d.ellipse((472, 570, 552, 650), fill=BG)
    d.polygon([(482, 620), (542, 620), (524, 690), (500, 690)], fill=BG)

    # Subtle radar rings around shield (Hello sensor waves)
    d.arc([140, 90, 884, 834], 200, 250, fill=PURPLE, width=16)
    d.arc([140, 90, 884, 834], 290, 340, fill=PURPLE, width=16)

    return img.resize((size, size), Image.LANCZOS)


def dib(img: Image.Image) -> bytes:
    w, h = img.size
    header = struct.pack("<IiiHHIIiiII", 40, w, h * 2, 1, 32, 0, 0, 0, 0, 0, 0)
    pixels = img.transpose(Image.FLIP_TOP_BOTTOM).tobytes("raw", "BGRA")
    mask_row = ((w + 31) // 32) * 4
    return header + pixels + b"\x00" * (mask_row * h)


def png_bytes(img: Image.Image) -> bytes:
    buf = io.BytesIO()
    img.save(buf, "PNG")
    return buf.getvalue()


def main() -> None:
    ASSETS.mkdir(parents=True, exist_ok=True)
    # 1. Save 256x256 high-res PNG
    img_256 = render(256)
    img_256.save(PNG_OUT, "PNG")
    print(f"Generated PNG: {PNG_OUT}")

    # 2. Build multi-resolution Windows ICO
    frames = [(s, png_bytes(render(s)) if s == 256 else dib(render(s))) for s in SIZES]
    out = struct.pack("<HHH", 0, 1, len(frames))
    offset = 6 + 16 * len(frames)
    for s, data in frames:
        out += struct.pack("<BBBBHHII", s if s < 256 else 0, s if s < 256 else 0, 0, 0, 1, 32, len(data), offset)
        offset += len(data)
    for _, data in frames:
        out += data
    ICO_OUT.write_bytes(out)
    print(f"Generated ICO: {ICO_OUT} ({len(out):,} bytes)")


if __name__ == "__main__":
    main()
