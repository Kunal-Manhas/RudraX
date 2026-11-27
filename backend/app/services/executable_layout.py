"""Bounded header validation before any native parser receives an executable."""

from dataclasses import dataclass
from struct import unpack_from


ARCHITECTURES = {3: ("x86", 32), 62: ("x64", 64), 183: ("arm64", 64)}
PE_MACHINES = {0x14C: 3, 0x8664: 62, 0xAA64: 183}


@dataclass(frozen=True)
class ExecutableLayout:
    format: str
    architecture: str
    bits: int
    entry: int
    ranges: tuple[tuple[int, int, int], ...]  # file offset, size, virtual address

    def window(self, budget: int) -> tuple[int, int, int]:
        for offset, size, address in self.ranges:
            if address <= self.entry < address + size:
                skip = self.entry - address
                return offset + skip, min(budget, size - skip), self.entry
        offset, size, address = self.ranges[0]
        return offset, min(size, budget), address


def _require(condition: bool) -> None:
    if not condition:
        raise ValueError("Malformed or unsupported executable layout.")


def _layout(kind: str, machine: int, bits: int, entry: int, ranges: list) -> ExecutableLayout:
    architecture, expected = ARCHITECTURES.get(machine, ("", 0))
    _require(bits == expected and bool(ranges))
    return ExecutableLayout(kind, architecture, bits, entry, tuple(ranges))


def inspect_layout(data: bytes) -> ExecutableLayout:
    if data.startswith(b"MZ"):
        return _pe(data)
    if data.startswith(b"\x7fELF"):
        return _elf(data)
    raise ValueError("Choose a supported PE executable, DLL, or ELF file.")


def _pe(data: bytes) -> ExecutableLayout:
    _require(len(data) >= 64)
    offset, = unpack_from("<I", data, 60)
    _require(64 <= offset <= len(data) - 24 and data[offset:offset + 4] == b"PE\0\0")
    machine, count, _, _, _, size, flags = unpack_from("<HHIIIHH", data, offset + 4)
    optional = offset + 24
    end = optional + size
    _require(1 <= count <= 96 and size >= 96 and end + 40 * count <= len(data) and bool(flags & 2))
    magic, = unpack_from("<H", data, optional)
    bits = {0x10B: 32, 0x20B: 64}.get(magic, 0)
    _require(bits > 0 and size >= (112 if bits == 64 else 96))
    entry, = unpack_from("<I", data, optional + 16)
    ranges = []
    for row in range(count):
        index = end + row * 40
        address, length, start = unpack_from("<III", data, index + 12)
        characteristics, = unpack_from("<I", data, index + 36)
        _require(not length or (start >= end + 40 * count and start + length <= len(data)))
        if length and characteristics & 0x20000000:
            ranges.append((start, length, address))
    return _layout("PE", PE_MACHINES.get(machine, 0), bits, entry, ranges)


def _elf(data: bytes) -> ExecutableLayout:
    _require(len(data) >= 52 and data[4:7] in (b"\x01\x01\x01", b"\x02\x01\x01"))
    wide = data[4] == 2
    size, program_size, section_size = (64, 56, 64) if wide else (52, 32, 40)
    _require(len(data) >= size)
    kind, machine, version, entry, phoff, shoff, _, hsize, phsize, phnum, shsize, shnum, names = unpack_from(
        "<HHIQQQIHHHHHH" if wide else "<HHIIIIIHHHHHH", data, 16,
    )
    _require(kind in (2, 3) and version == 1 and hsize == size and phsize == program_size
             and 1 <= phnum <= 128 and size <= phoff <= len(data) - phnum * phsize)
    _require((shoff == shnum == names == 0) or
             (1 <= shnum <= 1024 and names < shnum and shsize == section_size
              and size <= shoff <= len(data) - shnum * shsize))
    for row in range(shnum):
        index = shoff + row * shsize
        section_type, = unpack_from("<I", data, index + 4)
        start, length = unpack_from("<QQ" if wide else "<II", data, index + (24 if wide else 16))
        _require(section_type == 8 or not length or start + length <= len(data))  # SHT_NOBITS
    ranges = []
    for row in range(phnum):
        index = phoff + row * phsize
        if wide:
            ptype, flags, start, address, _, length, memory, _ = unpack_from("<IIQQQQQQ", data, index)
        else:
            ptype, start, address, _, length, memory, flags, _ = unpack_from("<IIIIIIII", data, index)
        _require(not length or start + length <= len(data))
        if ptype == 1:
            _require(length <= memory)
            if length and flags & 1:
                ranges.append((start, length, address))
    return _layout("ELF", machine, 64 if wide else 32, entry, ranges)
