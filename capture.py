"""Bounded, offline readers for classic pcap and common pcapng blocks."""
from dataclasses import dataclass
import struct
from pathlib import Path


class CaptureError(ValueError):
    """Malformed or unsupported capture."""


@dataclass(frozen=True)
class Frame:
    ns: int
    link: int
    data: bytes


MAX_BLOCK = 8 * 1024 * 1024
MAX_FILE = 256 * 1024 * 1024
MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1),
    b"\xa1\xb2\x3c\x4d": (">", 1),
}
SECTION = b"\x0a\x0d\x0d\x0a"


def read_exact(f, n):
    if not 0 <= n <= MAX_BLOCK:
        raise CaptureError("Capture record exceeds the supported size.")
    data = f.read(n)
    if len(data) != n:
        raise CaptureError("Truncated capture record.")
    return data


def stream(path: Path):
    with path.open("rb") as f:
        # The CLI accepts local regular files only; this also keeps reports bounded.
        if path.stat().st_size > MAX_FILE:
            raise CaptureError("Capture exceeds the 256 MiB local limit.")
        magic = read_exact(f, 4)
        if magic in MAGICS:
            yield from classic(f, *MAGICS[magic])
        elif magic == SECTION:
            f.seek(0)
            yield from ng(f)
        else:
            raise CaptureError("Expected a classic pcap or pcapng file.")


def classic(f, order, scale):
    major, minor, _, _, snap, link = struct.unpack(order + "HHiiII", read_exact(f, 20))
    if (major, minor) != (2, 4) or snap == 0:
        raise CaptureError("Unsupported pcap header.")
    while (header := f.read(16)):
        if len(header) != 16:
            raise CaptureError("Truncated pcap packet header.")
        sec, frac, captured, original = struct.unpack(order + "4I", header)
        if captured > snap or captured > original or frac * scale >= 10**9:
            raise CaptureError("Invalid pcap packet length or timestamp.")
        yield Frame(sec * 10**9 + frac * scale, link & 0xFFFF, read_exact(f, captured))


def options(data, order):
    pos = 0
    while pos + 4 <= len(data):
        code, length = struct.unpack_from(order + "HH", data, pos)
        pos += 4
        if code == 0:
            return
        if pos + ((length + 3) & ~3) > len(data):
            raise CaptureError("Truncated pcapng option.")
        yield code, data[pos:pos + length]
        pos += (length + 3) & ~3


def ng(f):
    order = None
    interfaces = []
    skipped_untimed = 0
    while (head := f.read(8)):
        if len(head) != 8:
            raise CaptureError("Truncated pcapng block header.")
        if head[:4] == SECTION:
            bom = read_exact(f, 4)
            order = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}.get(bom)
            if order is None:
                raise CaptureError("Invalid pcapng byte order.")
            length = struct.unpack(order + "I", head[4:])[0]
            if length < 28 or length % 4:
                raise CaptureError("Invalid section header length.")
            body = read_exact(f, length - 12)
            if struct.unpack_from(order + "H", body)[0] != 1:
                raise CaptureError("Unsupported pcapng major version.")
            interfaces = []
        else:
            if order is None:
                raise CaptureError("pcapng is missing its section header.")
            kind, length = struct.unpack(order + "2I", head)
            if length < 12 or length % 4:
                raise CaptureError("Invalid pcapng block length.")
            body = read_exact(f, length - 8)
        if struct.unpack_from(order + "I", body, len(body) - 4)[0] != length:
            raise CaptureError("pcapng block length trailer does not match.")
        if head[:4] == SECTION:
            continue
        data = body[:-4]
        if kind == 1:                       # Interface Description Block
            if len(data) < 8:
                raise CaptureError("Truncated pcapng interface.")
            link, _, snap = struct.unpack_from(order + "HHI", data)
            denom, offset = 10**6, 0
            for code, value in options(data[8:], order):
                if code == 9 and len(value) == 1:
                    n = value[0]
                    denom = (2 ** (n & 127)) if n & 128 else (10 ** n)
                elif code == 14 and len(value) == 8:
                    offset = struct.unpack(order + "q", value)[0]
            interfaces.append((link, snap, denom, offset))
        elif kind == 6:                     # Enhanced Packet Block
            if len(data) < 20:
                raise CaptureError("Truncated pcapng packet fields.")
            iface, hi, lo, captured, original = struct.unpack_from(order + "5I", data)
            if iface >= len(interfaces):
                raise CaptureError("pcapng packet references an unknown interface.")
            link, snap, denom, offset = interfaces[iface]
            if ((captured + 3) & ~3) > len(data)-20 or captured > original or (snap and captured > snap):
                raise CaptureError("Invalid pcapng packet length.")
            ticks = (hi << 32) | lo
            yield Frame(offset * 10**9 + ticks * 10**9 // denom, link, data[20:20+captured])
        elif kind == 3:
            skipped_untimed += 1
    if skipped_untimed:
        raise CaptureError("Untimed pcapng Simple Packet Blocks are unsupported; export timestamped packets.")
