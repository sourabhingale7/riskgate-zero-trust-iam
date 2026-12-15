"""Generate the application icon.

Committed alongside the .ico it produces so the icon has a provenance rather than
appearing in the tree with no explanation. Run it only when the icon should change:

    docker run --rm -v "${PWD}:/w" -w /w python:3.12-slim sh -c \
        "pip install --quiet pillow && python make-icon.py"

The mark is a closed padlock shackle over a horizontal band, in the same navy the
documents are set in. It reads at 16 px, which is the only size that is genuinely
difficult: the shackle is drawn at a stroke width that survives downsampling, and
the band gives the glyph a solid base so it does not dissolve into three dots.
"""
from PIL import Image, ImageDraw

NAVY = (31, 56, 100, 255)
PAPER = (255, 255, 255, 255)
SIZES = [16, 24, 32, 48, 64, 128, 256]


def draw(size: int) -> Image.Image:
    # Drawn at 8x and downsampled: PIL has no antialiased primitives, so
    # supersampling is what keeps the shackle's curve clean at small sizes.
    scale = 8
    s = size * scale
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)

    radius = int(s * 0.18)
    d.rounded_rectangle([0, 0, s - 1, s - 1], radius=radius, fill=NAVY)

    # Body of the lock.
    bw, bh = int(s * 0.52), int(s * 0.34)
    bx, by = (s - bw) // 2, int(s * 0.52)
    d.rounded_rectangle([bx, by, bx + bw, by + bh],
                        radius=int(s * 0.05), fill=PAPER)

    # Shackle: an arc, thick enough that 16 px keeps it.
    sw = int(s * 0.085)
    aw, ah = int(s * 0.34), int(s * 0.30)
    ax, ay = (s - aw) // 2, int(s * 0.24)
    d.arc([ax, ay, ax + aw, ay + ah + int(s * 0.10)],
          start=180, end=360, fill=PAPER, width=sw)
    d.rectangle([ax, ay + ah // 2 + int(s * 0.05), ax + sw, by], fill=PAPER)
    d.rectangle([ax + aw - sw, ay + ah // 2 + int(s * 0.05), ax + aw, by], fill=PAPER)

    # Keyhole, cut back to the navy so the body reads as a lock and not a card.
    kr = int(s * 0.055)
    kx, ky = s // 2, by + int(bh * 0.38)
    d.ellipse([kx - kr, ky - kr, kx + kr, ky + kr], fill=NAVY)
    d.polygon([(kx - int(kr * 0.55), ky), (kx + int(kr * 0.55), ky),
               (kx + int(kr * 0.35), by + bh - int(s * 0.055)),
               (kx - int(kr * 0.35), by + bh - int(s * 0.055))], fill=NAVY)

    return img.resize((size, size), Image.LANCZOS)


frames = [draw(n) for n in SIZES]
frames[-1].save("RiskGate.ico", format="ICO",
                sizes=[(n, n) for n in SIZES], append_images=frames[:-1])
print(f"wrote RiskGate.ico with {len(SIZES)} resolutions: {SIZES}")
