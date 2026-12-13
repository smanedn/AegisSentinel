#!/usr/bin/env python3
"""Render AegisSentinel raster PNG and Windows ICO icons using Python stdlib only."""

from __future__ import annotations

import math
import struct
import zlib
from pathlib import Path

# Palette matching assets/logo.svg and assets/logo-mark.svg (AegisInfra style)
_SLATE_DARK = (15, 23, 42)     # #0f172a
_SLATE_MID = (30, 41, 59)      # #1e293b
_SKY = (56, 189, 248)          # #38bdf8
_BLUE = (37, 99, 235)          # #2563eb
_MUTED = (148, 163, 184)       # #94a3b8
_WHITE = (248, 250, 252)       # #f8fafc


def _lerp_color(
    c1: tuple[int, int, int], c2: tuple[int, int, int], t: float
) -> tuple[int, int, int]:
    t = max(0.0, min(1.0, t))
    return (
        round(c1[0] + (c2[0] - c1[0]) * t),
        round(c1[1] + (c2[1] - c1[1]) * t),
        round(c1[2] + (c2[2] - c1[2]) * t),
    )


def _blend(
    base: tuple[int, int, int], over: tuple[int, int, int], alpha: float
) -> tuple[int, int, int]:
    return _lerp_color(base, over, alpha)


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
    # Matches path: M56 20 L86 31 V54 C86 73 72 86 56 92 C40 86 26 73 26 54 V31 Z
    right_curve = _cubic_bezier((86.0, 54.0), (86.0, 73.0), (72.0, 86.0), (56.0, 92.0))
    left_curve = _cubic_bezier((56.0, 92.0), (40.0, 86.0), (26.0, 73.0), (26.0, 54.0))
    return [
        (56.0, 20.0),
        (86.0, 31.0),
        *right_curve,
        *left_curve[1:],
        (26.0, 31.0),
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
    """Sample normalized square viewport (x in [14..98], y in [14..98])."""
    if vx < 23.0 or vx > 89.0 or vy < 17.0 or vy > 95.0:
        return (0, 0, 0, 0)

    # Diagonal gradient parameter across shield bounds (26..86, 20..92)
    grad_t = ((vx - 26.0) / 60.0 + (vy - 20.0) / 72.0) * 0.5

    # Blips on top
    if math.hypot(vx - 56.0, vy - 55.0) <= 2.8:
        return (*_SKY, 255)
    if math.hypot(vx - 63.5, vy - 47.5) <= 2.1:
        return (*_WHITE, 255)
    if math.hypot(vx - 47.5, vy - 61.5) <= 2.0:
        return (*_BLUE, 255)

    # Sweep ray
    if _dist_to_segment(vx, vy, 56.0, 55.0, 68.4, 42.6) <= 1.0:
        return (*_SKY, 255)

    # Shield border (check outside/edge fast)
    inside_shield = _point_in_polygon(vx, vy, _SHIELD_POLY)
    if not inside_shield:
        d_border = min(
            _dist_to_segment(vx, vy, ax, ay, bx, by) for (ax, ay), (bx, by) in _SHIELD_SEGMENTS
        )
        if d_border <= 1.6:
            return (*_lerp_color(_SKY, _BLUE, grad_t), 255)
        return (0, 0, 0, 0)

    # Inside shield: check border stroke first when near outer boundary
    if vx < 29.0 or vx > 83.0 or vy < 34.0 or vy > 52.0:
        d_border = min(
            _dist_to_segment(vx, vy, ax, ay, bx, by) for (ax, ay), (bx, by) in _SHIELD_SEGMENTS
        )
        if d_border <= 1.6:
            return (*_lerp_color(_SKY, _BLUE, grad_t), 255)

    color = _lerp_color(_SLATE_DARK, _SLATE_MID, grad_t)

    # Radar disc & rings centered at (56, 55)
    dx = vx - 56.0
    dy = vy - 55.0
    r = math.hypot(dx, dy)
    if r <= 18.25:
        if r <= 17.5:
            color = _blend(color, _SLATE_MID, 0.6)
        if dx >= 0.0 and dy <= 0.0 and dx <= -dy and r <= 17.5:
            color = _blend(color, _SKY, 0.24)
        if abs(dy) <= 0.6 or abs(dx) <= 0.6:
            color = _blend(color, _MUTED, 0.55)
        if abs(r - 10.0) <= 0.75:
            color = _BLUE
        if abs(r - 17.5) <= 0.8:
            color = _SKY

    return (*color, 255)


def render_png(size: int, oversample: int = 2) -> bytes:
    """Render an RGBA PNG of ``size x size`` pixels centered on ``[14..98]``."""
    scale = 84.0 / size
    sub_count = oversample * oversample
    offsets = [(i + 0.5) / oversample for i in range(oversample)]
    rows = bytearray()

    for py in range(size):
        rows.append(0)
        for px in range(size):
            r_acc = g_acc = b_acc = a_acc = 0.0
            for oy in offsets:
                vy = 14.0 + (py + oy) * scale
                for ox in offsets:
                    vx = 14.0 + (px + ox) * scale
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
