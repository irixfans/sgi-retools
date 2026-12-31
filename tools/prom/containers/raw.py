"""Any bytes: one segment, the whole image. Always the last container tried."""
import struct

from ..model import Segment

NAME = 'raw'
BOOT_ROM = 0xbfc00000       # where the CPU fetches after reset
CACHED = 0x9fc00000         # the same ROM through kseg0
MIN_SLOTS = 64


def probe(data):
    return 'fallback'


def vector_table(data):
    """Bytes of the vector table at the head of a boot PROM, or 0. The reset slot jumps just past the table, and every
    8-byte slot of it is a jump into the image's own boot ROM address and a nop."""
    if len(data) < MIN_SLOTS * 8 or data[0] >> 2 != 2:
        return 0
    end = ((struct.unpack_from('>I', data)[0] & 0x3ffffff) << 2) - (BOOT_ROM & 0x0fffffff)
    if not MIN_SLOTS * 8 <= end < len(data) or end % 8:
        return 0
    words = struct.unpack_from('>%dI' % (end // 4), data)
    for jump, delay in zip(words[::2], words[1::2]):
        target = ((jump & 0x3ffffff) << 2) - (BOOT_ROM & 0x0fffffff)
        if jump >> 26 != 2 or delay or not 0 <= target < len(data):
            return 0
    return end


def link_base(data):
    """Where the image is linked: the ROM's cached view when more of its words point there than at the uncached one."""
    words = struct.unpack_from('>%dI' % (len(data) // 4), data)
    cached, uncached = (sum(base <= w < base + len(data) for w in words) for base in (CACHED, BOOT_ROM))
    return CACHED if cached > uncached else BOOT_ROM


def unpack(data):
    seg = Segment('image', data, stored_length=len(data))
    end = vector_table(data)
    if end:
        seg.load, seg.entry = link_base(data), BOOT_ROM
        seg.default_regions = [{'name': 'vectors', 'address': seg.load, 'offset': 0, 'length': end, 'kind': 'vectors', 'grade': 'inferred'},
                               {'name': 'code', 'address': seg.load + end, 'offset': end, 'length': len(data) - end, 'kind': 'code',
                                'grade': 'inferred'}]
    return [seg], None
