#!/usr/bin/env python3
"""Render AegisSentinel raster PNG and Windows ICO icons using Python stdlib only."""

from __future__ import annotations

import math
import struct
import zlib
from pathlib import Path

# Colors matching assets/logo-mark.svg
_BG_FILL = (15, 23, 42)     # #0F172A
_BORDER = (14, 165, 233)    # #0EA5E9
_CHEVRON = (248, 250, 252)  # #F8FAFC
_NODE = (56, 189, 248)      # #38BDF8


def _cubic_bezier(
    p0: tuple[float, float],
    p1: tuple[float, float],
    p2: tuple[float, float],
    p3: tuple[float, float],
    steps: int = 24,
) -> list[tuple[float, float]]:
    pts: list[tuple[float, float]] = []
    for i in range(steps + 1):
        t = i / steps
        u = 1.0 - t
        x = (
            u**3 * p0[0]
            + 3 * u**2 * t * p1[0]
            + 3 * u * t**2 * p2[0]
            + t**3 * p3[0]
        )
        y = (
            u**3 * p0[1]
            + 3 * u**2 * t * p1[1]
            + 3 * u * t**2 * p2[1]
            + t**3 * p3[1]
        )
        pts.append((x, y))
    return pts


def _build_shield_polygon() -> list[tuple[float, float]]:
    right_curve = _cubic_bezier((52.0, 29.5), (52.0, 43.2), (43.4, 53.6), (32.0, 58.0))
    left_curve = _cubic_bezier((32.0, 58.0), (20.6, 53.6), (12.0, 43.2), (12.0, 29.5))
    return [
        (32.0, 6.0),
        (52.0, 14.5),
        *right_curve,
        *left_curve[1:],
        (12.0, 14.5),
    ]


_SHIELD_POLY = _build_shield_polygon()
_SHIELD_SEGMENTS = [
    (_SHIELD_POLY[i], _SHIELD_POLY[(i + 1) % len(_SHIELD_POLY)])
    for i in range(len(_SHIELD_POLY))
]


def _point_in_polygon(px: float, py: float, poly: list[tuple[float, float]]) -> bool:
    inside = False
    n = len(poly)
    j = n - 1
    for i in range(n):
        xi, yi = poly[i]
        xj, yj = poly[j]
        if ((yi > py) != (yj > py)) and (px < (xj - xi) * (py - yi) / (yj - yi) + xi):
            inside = not inside
        j = i
    return inside


def _dist_to_segment(
    px: float, py: float, ax: float, ay: float, bx: float, by: float
) -> float:
    vx = bx - ax
    vy = by - ay
    denom = vx * vx + vy * vy
    if denom == 0.0:
        return math.hypot(px - ax, py - ay)
    t = max(0.0, min(1.0, ((px - ax) * vx + (py - ay) * vy) / denom))
    return math.hypot(px - (ax + t * vx), py - (ay + t * vy))


def _sample(vx: float, vy: float) -> tuple[int, int, int, int]:
    """Return RGBA (0..255) at normalized 0..64 SVG coordinate (vx, vy)."""
    if vx < 9.5 or vx > 54.5 or vy < 3.5 or vy > 60.5:
        return (0, 0, 0, 0)

    if math.hypot(vx - 32.0, vy - 35.5) <= 3.4:
        return (*_NODE, 255)

    d_chev = min(
        _dist_to_segment(vx, vy, 22.5, 41.0, 32.0, 20.0),
        _dist_to_segment(vx, vy, 32.0, 20.0, 41.5, 41.0),
    )
    if d_chev <= 1.9:
        return (*_CHEVRON, 255)

    # Interior fast-path away from the border
    if 14.0 <= vx <= 50.0 and 16.5 <= vy <= 42.0 and _point_in_polygon(vx, vy, _SHIELD_POLY):
        return (*_BG_FILL, 255)

    d_border = min(
        _dist_to_segment(vx, vy, ax, ay, bx, by) for (ax, ay), (bx, by) in _SHIELD_SEGMENTS
    )
    if d_border <= 1.5:
        return (*_BORDER, 255)

    if _point_in_polygon(vx, vy, _SHIELD_POLY):
        return (*_BG_FILL, 255)

    return (0, 0, 0, 0)


def render_png(size: int, oversample: int = 2) -> bytes:
    """Render an RGBA PNG of ``size x size`` pixels with ``oversample x oversample`` AA."""
    scale = 64.0 / size
    sub_count = oversample * oversample
    offsets = [(i + 0.5) / oversample for i in range(oversample)]
    rows = bytearray()

    for py in range(size):
        rows.append(0)  # PNG filter type 0 (None)
        for px in range(size):
            r_acc = g_acc = b_acc = a_acc = 0.0
            for oy in offsets:
                vy = (py + oy) * scale
                for ox in offsets:
                    vx = (px + ox) * scale
                    r, g, b, a = _sample(vx, vy)
                    if a:
                        alpha = a / 255.0
                        r_acc += r * alpha
                        g_acc += g * alpha
                        b_acc += b * alpha
                        a_acc += alpha
            if a_acc == 0.0:
                rows.extend((0, 0, 0, 0))
            else:
                out_a = min(255, round((a_acc / sub_count) * 255))
                rows.extend((
                    min(255, round(r_acc / a_acc)),
                    min(255, round(g_acc / a_acc)),
                    min(255, round(b_acc / a_acc)),
                    out_a,
                ))

    def chunk(tag: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
        return struct.pack("!I", len(payload)) + tag + payload + struct.pack("!I", crc)

    ihdr = struct.pack("!IIBBBBB", size, size, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(rows), level=9)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", idat)
        + chunk(b"IEND", b"")
    )


def build_ico(frames: list[tuple[int, bytes]]) -> bytes:
    """Pack PNG-encoded square frames into a Windows ``.ico`` container."""
    header = struct.pack("<HHH", 0, 1, len(frames))
    entries = bytearray()
    payload = bytearray()
    offset = 6 + 16 * len(frames)
    for size, png_bytes in frames:
        dim = 0 if size >= 256 else size
        entries += struct.pack(
            "<BBBBHHII",
            dim,
            dim,
            0,
            0,
            1,
            32,
            len(png_bytes),
            offset,
        )
        payload += png_bytes
        offset += len(png_bytes)
    return header + bytes(entries) + bytes(payload)


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    assets = root / "assets"
    assets.mkdir(parents=True, exist_ok=True)

    png_256 = render_png(256, oversample=2)
    png_64 = render_png(64, oversample=3)
    png_32 = render_png(32, oversample=4)

    (assets / "logo-mark.png").write_bytes(png_256)
    (assets / "aegis.ico").write_bytes(
        build_ico([(256, png_256), (64, png_64), (32, png_32)])
    )
    print(f"Wrote {assets / 'logo-mark.png'} and {assets / 'aegis.ico'}")


if __name__ == "__main__":
    main()
