"""Generate crisp 32x32 pixel-art icons (macOS .icns + Windows .ico) for Win-Mac Link."""

from __future__ import annotations

from pathlib import Path
import subprocess
from PIL import Image

BG = (17, 22, 34, 255)        # #111622 deep slate
BORDER = (45, 57, 86, 255)    # #2D3956 crisp rim
INNER = (25, 32, 50, 255)     # #192032 subtle inner glow
BEZEL = (220, 230, 242, 255)  # #DCE6F2 light bezel
DIM_BEZEL = (74, 88, 122, 255)
MAC_BLUE = (92, 200, 255, 255)    # #5CC8FF
MAC_DARK = (38, 112, 168, 255)
WIN_ORANGE = (255, 122, 89, 255)  # #FF7A59
WIN_GOLD = (255, 184, 77, 255)    # #FFB84D
WIN_DARK = (158, 62, 46, 255)
LINK_MINT = (110, 231, 183, 255)  # #6EE7B7
WHITE = (255, 255, 255, 255)
TRANSPARENT = (0, 0, 0, 0)


def base_tile() -> Image.Image:
    img = Image.new("RGBA", (32, 32), TRANSPARENT)
    px = img.load()
    for y in range(2, 30):
        for x in range(2, 30):
            # 2px chamfered pixel corners
            if (x in (2, 29) and y in (2, 3, 28, 29)) or (y in (2, 29) and x in (2, 3, 28, 29)):
                continue
            is_border = (
                x in (2, 29)
                or y in (2, 29)
                or (x in (3, 28) and y in (3, 28))
            )
            px[x, y] = BORDER if is_border else BG
    return img


def rect(px, x0: int, y0: int, x1: int, y1: int, color) -> None:
    for y in range(y0, y1 + 1):
        for x in range(x0, x1 + 1):
            px[x, y] = color


def draw_cursor(px, ox: int, oy: int, accent) -> None:
    # Crisp 6x7 pixel arrow cursor with dark outline
    shape = [
        "1.....",
        "11....",
        "121...",
        "1221..",
        "12221.",
        "12111.",
        "11.1..",
    ]
    for dy, row in enumerate(shape):
        for dx, ch in enumerate(row):
            if ch == "1":
                px[ox + dx, oy + dy] = WHITE
            elif ch == "2":
                px[ox + dx, oy + dy] = accent


def make_mac_icon() -> Image.Image:
    img = base_tile()
    px = img.load()

    # Left: compact Windows peer node (receiving)
    rect(px, 5, 11, 10, 17, DIM_BEZEL)
    rect(px, 6, 12, 7, 13, WIN_ORANGE)
    rect(px, 8, 12, 9, 13, WIN_GOLD)
    rect(px, 6, 14, 7, 15, WIN_GOLD)
    rect(px, 8, 14, 9, 15, WIN_ORANGE)
    rect(px, 7, 18, 8, 18, DIM_BEZEL)

    # Right: active Mac display
    rect(px, 16, 7, 26, 16, BEZEL)
    rect(px, 17, 8, 25, 15, MAC_DARK)
    rect(px, 18, 9, 24, 14, MAC_BLUE)
    # Bright pixel glint
    px[19, 10] = WHITE
    px[20, 10] = WHITE
    # Stand
    rect(px, 20, 17, 22, 18, BEZEL)
    rect(px, 18, 19, 24, 19, BEZEL)

    # Energy bridge flowing left
    px[11, 13] = LINK_MINT
    px[13, 13] = LINK_MINT
    px[15, 13] = MAC_BLUE
    px[12, 14] = MAC_BLUE
    px[14, 14] = LINK_MINT

    # Pixel cursor + status bar
    draw_cursor(px, 11, 20, MAC_BLUE)
    rect(px, 6, 26, 25, 26, INNER)
    rect(px, 21, 26, 25, 26, MAC_BLUE)
    return img


def make_win_icon() -> Image.Image:
    img = base_tile()
    px = img.load()

    # Left: active Windows 4-pane display
    rect(px, 5, 7, 15, 17, BEZEL)
    rect(px, 6, 8, 14, 16, BG)
    rect(px, 7, 9, 9, 11, WIN_ORANGE)
    rect(px, 11, 9, 13, 11, WIN_GOLD)
    rect(px, 7, 13, 9, 15, WIN_GOLD)
    rect(px, 11, 13, 13, 15, WIN_ORANGE)
    px[7, 9] = WHITE
    # Laptop base
    rect(px, 4, 18, 16, 19, BEZEL)

    # Right: compact Mac peer node
    rect(px, 21, 11, 26, 17, DIM_BEZEL)
    rect(px, 22, 12, 25, 15, MAC_DARK)
    rect(px, 23, 13, 24, 14, MAC_BLUE)
    rect(px, 23, 18, 24, 18, DIM_BEZEL)

    # Matching energy bridge
    px[16, 13] = WIN_ORANGE
    px[18, 13] = LINK_MINT
    px[20, 13] = LINK_MINT
    px[17, 14] = LINK_MINT
    px[19, 14] = WIN_GOLD

    # Pixel cursor + status bar
    draw_cursor(px, 17, 20, WIN_ORANGE)
    rect(px, 6, 26, 25, 26, INNER)
    rect(px, 6, 26, 10, 26, WIN_ORANGE)
    return img


def main() -> None:
    assets = Path(__file__).parent / "assets"
    assets.mkdir(exist_ok=True)

    mac_32 = make_mac_icon()
    win_32 = make_win_icon()

    mac_32.resize((256, 256), Image.NEAREST).save(assets / "mac_preview.png")
    win_32.resize((256, 256), Image.NEAREST).save(assets / "win_preview.png")

    # Build macOS .icns via iconutil
    iconset = assets / "mac_icon.iconset"
    iconset.mkdir(exist_ok=True)
    sizes = [16, 32, 64, 128, 256, 512]
    for s in sizes:
        mac_32.resize((s, s), Image.NEAREST).save(iconset / f"icon_{s}x{s}.png")
        if s <= 256:
            mac_32.resize((s * 2, s * 2), Image.NEAREST).save(iconset / f"icon_{s}x{s}@2x.png")
    mac_32.resize((1024, 1024), Image.NEAREST).save(iconset / "icon_512x512@2x.png")
    subprocess.run(["iconutil", "-c", "icns", str(iconset), "-o", str(assets / "mac_icon.icns")], check=True)

    # Build Windows multi-size .ico
    win_sizes = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
    win_256 = win_32.resize((256, 256), Image.NEAREST)
    win_256.save(assets / "win_icon.ico", format="ICO", sizes=win_sizes)
    print("Generated:", assets / "mac_icon.icns", "and", assets / "win_icon.ico")


if __name__ == "__main__":
    main()
