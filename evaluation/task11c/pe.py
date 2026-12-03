"""Minimal read-only PE32+ reader (standard library only). Nothing here executes a target."""
import hashlib
import struct
from pathlib import Path


class PE:
    def __init__(self, path):
        self.data = d = Path(path).read_bytes()
        pe = struct.unpack_from('<I', d, 0x3C)[0]
        if d[pe:pe + 4] != b'PE\0\0' or struct.unpack_from('<H', d, pe + 24)[0] != 0x20B:
            raise ValueError('not a PE32+ file: %s' % path)
        count, self.timestamp, self.symtab, self.nsyms, opt = struct.unpack_from('<HIIIH', d, pe + 6)
        self.image_base = struct.unpack_from('<Q', d, pe + 24 + 24)[0]
        ndirs = struct.unpack_from('<I', d, pe + 24 + 108)[0]
        self.dirs = [struct.unpack_from('<II', d, pe + 24 + 112 + 8 * i) for i in range(ndirs)]
        self.sections = []
        for i in range(count):
            at = pe + 24 + opt + 40 * i
            vsize, va, rsize, raw = struct.unpack_from('<4I', d, at + 8)
            self.sections.append((d[at:at + 8].rstrip(b'\0').decode('latin1'), va, vsize, raw, rsize))

    def section(self, name):
        """(rva, virtual-size bytes), zero-filled past the raw data."""
        for n, va, vsize, raw, rsize in self.sections:
            if n == name:
                return va, self.data[raw:raw + min(rsize, vsize)].ljust(vsize, b'\0')
        return None

    def read(self, rva, size):
        for _, va, vsize, raw, rsize in self.sections:
            if va <= rva < va + vsize:
                off = rva - va
                return self.data[raw + off:raw + min(off + size, rsize)]
        raise ValueError('rva outside sections: %#x' % rva)

    def cstr(self, rva):
        return self.read(rva, 512).split(b'\0')[0].decode('latin1')

    def imports(self):
        out, at = [], self.dirs[1][0]
        while at:
            ilt, _, _, name, iat = struct.unpack('<5I', self.read(at, 20))
            if not name:
                break
            dll, i = self.cstr(name), 0
            while True:
                entry = struct.unpack('<Q', self.read((ilt or iat) + 8 * i, 8))[0]
                if not entry:
                    break
                out.append((dll, '#%d' % (entry & 0xFFFF) if entry >> 63 else self.cstr((entry & 0x7FFFFFFF) + 2)))
                i += 1
            at += 20
        return out


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()
