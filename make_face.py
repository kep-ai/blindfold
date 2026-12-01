"""Generate the synthetic cartoon face used as the demo profile photo."""
from pathlib import Path

from PIL import Image, ImageDraw


def make_face(path: Path, size: int = 320) -> None:
    img = Image.new("RGB", (size, size), (200, 220, 240))
    d = ImageDraw.Draw(img)
    s = size / 320
    def e(x0, y0, x1, y1, **kw):
        d.ellipse([x0 * s, y0 * s, x1 * s, y1 * s], **kw)
    e(70, 190, 250, 400, fill=(60, 90, 160))                       # shoulders
    e(135, 190, 185, 260, fill=(224, 172, 130))                    # neck
    e(75, 30, 245, 230, fill=(120, 80, 50))                        # hair back
    e(85, 55, 235, 235, fill=(235, 185, 145), outline=(150, 100, 70), width=2)  # face
    e(70, 125, 92, 170, fill=(228, 176, 136))                      # ears
    e(228, 125, 250, 170, fill=(228, 176, 136))
    for cx in (125, 195):                                          # eyes
        e(cx - 18, 118, cx + 18, 144, fill=(255, 255, 255), outline=(60, 40, 30), width=2)
        e(cx - 8, 121, cx + 8, 141, fill=(70, 40, 20))
        e(cx - 3, 126, cx + 3, 132, fill=(0, 0, 0))
        d.line([(cx - 22) * s, 106 * s, (cx + 20) * s, 104 * s], fill=(70, 45, 25), width=int(5 * s))
    d.line([160 * s, 135 * s, 154 * s, 180 * s, 166 * s, 182 * s], fill=(190, 135, 100), width=int(3 * s))  # nose
    d.arc([125 * s, 185 * s, 195 * s, 215 * s], 10, 170, fill=(150, 50, 50), width=int(4 * s))               # smile
    img.save(path)


if __name__ == "__main__":
    out = Path(__file__).parent / "checkout" / "face.png"
    make_face(out)
    print(out)
