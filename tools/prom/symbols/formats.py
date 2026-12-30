"""Rows for the objects the asset readers decode: fonts, icons, the logo's run-length stream and the ADPCM tunes.
The code reaches many of them only through structures no scan follows; the reader fixes each element's width."""
import struct

from ..assets import arcs, audio, glyphs

KEPT_TYPES = ('unsigned char[', 'char[')        # what an access has not proven and a decoded format may replace
SIZES = {'unsigned char': 1, 'unsigned short': 2, 'unsigned int': 4, 'void *': 4}


def spans(data):
    """[(offset, element type, count)] of what the readers find in a big-endian PROM with a dialog icon table; [] without
    that table, which says the image is one the readers know."""
    dialog = arcs.find_dialog_table(data)
    if dialog is None or dialog[1] != 4:
        return []
    table, _, base, icons = dialog
    out = [(table + 8 * k, 'void *', 1) for k in range(len(icons))]
    out += [(table + 8 * k + 4, 'unsigned short', 2) for k in range(len(icons))]
    out += [(at, 'unsigned short', stride * h // 2) for at, _, h, stride in icons]
    for icon in arcs.find_icons(data, base, 4):
        out += [(icon['offset'], 'unsigned int', 4), (icon['offset'] + 16, 'void *', 1)]
        for n, layer in enumerate(icon['layers'] + [None]):      # the list ends in a zero entry
            at = icon['layer_offset'] + 24 * n
            out += [(at, 'unsigned int', 5), (at + 20, 'void *', 1)]
            if layer:
                out.append((layer['bitmap_offset'], 'unsigned short', glyphs.stride(layer['width']) * layer['height']))
    for font in arcs.scan_fonts(data):
        out.append((font['raster_offset'], 'unsigned short', font['raster_shorts']))
        for k in range(font['entry_count']):
            at = font['fc_offset'] + 8 * k
            out += [(at, 'unsigned short', 1), (at + 2, 'unsigned char', 4), (at + 6, 'unsigned short', 1)]
        if font['tagline']:
            at, chars = font['tagline']
            out.append((at, 'unsigned char', len(chars) + 1))
    for mark in arcs.find_rle_wordmarks(data):
        out += [(mark['start'], 'unsigned char', mark['encoded_length']), (mark['header'], 'unsigned int', 2)]
    out += _timings(data, base)
    step = audio.find_adpcm_step_table(data)
    if step is not None:
        out += [(step - 0x40, 'unsigned int', len(audio.ADPCM_INDEX_TABLE)), (step, 'unsigned int', len(audio.ADPCM_STEP_TABLE))]
        for stream in audio.discover_adpcm_streams(data, step):
            out += [(stream.data_offset, 'unsigned char', stream.byte_len), (stream.len_word_offset, 'unsigned int', 1)]
    return out


def _timings(data, base):
    """Newport video timing descriptors: each names its frame and line tables with their halfword counts, and both sit
    right before it, so the counts check the match."""
    out = []
    for at in range(0, len(data) - 36, 4):
        frame, frames, line, lines, short, byte = struct.unpack_from('>12xIH2xIH2x2I', data, at)
        frame, line, short, byte = (p - base for p in (frame, line, short, byte))
        if not (0 < short < byte < frame < len(data) and frames and line == frame + 2 * frames
                and 0 <= at - (line + 2 * lines) < 4):
            continue
        out += [(at, 'unsigned int', 1), (at + 4, 'unsigned short', 4), (at + 16, 'unsigned short', 2), (at + 24, 'unsigned short', 2)]
        out += [(at + k, 'void *', 1) for k in (12, 20, 28, 32)]
        out += [(short, 'unsigned short', (byte - short) // 2), (byte, 'unsigned char', frame - byte),
                (frame, 'unsigned short', frames), (line, 'unsigned short', lines)]
    return out


def register_tables(data, base):
    """[(offset, element type, count)] of the tables printf's %R decodes: records {mask, shift, name, format, values},
    ended by a zero record, and the {value, name} lists their values fields point at. base is the image's address."""
    def word(at):
        return struct.unpack_from('>I', data, at)[0]

    def inside(p):
        at = (p & 0x1fffffff) - (base & 0x1fffffff)
        return at if p >> 30 == 2 and 0 <= at < len(data) else None

    def text(p, need=b''):
        at = inside(p)
        end = -1 if at is None else data.find(0, at, at + 80)
        got = data[at:end] if end > 0 else b''
        return bool(got) and need in got and all(32 <= c < 127 or c in (9, 10) for c in got)

    def values(at):
        found = []
        while at + 8 <= len(data) and text(word(at + 4)):
            found += [(at, 'unsigned int', 1), (at + 4, 'void *', 1)]
            at += 8
        return found + [(at, 'unsigned int', 2)] if found and data[at:at + 8] == bytes(8) else None

    out, at = [], 0
    while at + 40 <= len(data):
        found, k = [], at
        while k + 20 <= len(data):
            mask, shift, name, fmt, more = struct.unpack_from('>IiIII', data, k)
            if not (mask and -32 < shift < 32 and (name or fmt or more) and (not name or text(name)) and (not fmt or text(fmt, b'%'))):
                break
            listed = [] if not more else None if inside(more) is None or more % 4 else values(inside(more))
            if listed is None:
                break
            found += [(k, 'unsigned int', 2), (k + 8, 'void *', 3)] + listed
            k += 20
        if found and data[k:k + 20] == bytes(20):
            out += found + [(k, 'unsigned int', 5)]
            at = k + 20
        else:
            at += 4
    return out


def apply(doc, ready, refs):
    """Lay the decoded objects over the data list. A row the code's accesses or a pointer pass typed stays; a byte or
    string placeholder the format covers gives way. Returns {(segment, address)} of the register tables' pointer fields."""
    fields = set()
    for unit, img in ready:
        if img is None or img.base >> 32:
            continue
        seg = unit.segment
        mine = [r for r in doc['data'] if r['address']['segment'] == seg]
        rest = [r for r in doc['data'] if r['address']['segment'] != seg]
        tables = register_tables(img.data, img.base)
        fields |= {(seg, img.base + off + 4 * k) for off, t, n in tables if t == 'void *' for k in range(n)}
        decoded = spans(img.data) + tables
        found = [(img.base + off, t, n) for off, t, n in decoded if off + SIZES[t] * n <= img.size]
        if not found:
            continue
        words = {a + k for a, t, n in found if SIZES[t] == 4 for k in range(0, 4 * n, 4)}
        for r in mine:        # a table named from the text holds words the readers prove: keep its name, give it a type
            a, z = int(r['address']['address'], 16), int(r['size'], 16)
            if r['name_kind'] == 'working-label' and r['type'].startswith('unsigned char[') and not (a % 4 or z % 4) \
                    and all(x in words for x in range(a, a + z, 4)):
                r['type'] = 'unsigned int' if z == 4 else 'unsigned int[%d]' % (z // 4)

        def solid(r):
            return r['name_kind'] != 'placeholder' or r.get('accessed') or not r['type'].startswith(KEPT_TYPES)
        held = bytearray(img.size)
        for r in mine:
            if solid(r):
                a, z = int(r['address']['address'], 16) - img.base, int(r['size'], 16)
                held[max(a, 0):max(a + z, 0)] = b'\1' * len(held[max(a, 0):max(a + z, 0)])
        new, taken = [], bytearray(img.size)
        for a, t, n in sorted(found):
            w, off = SIZES[t], a - img.base
            run = None
            for k in range(n + 1):
                at = off + w * k
                if k < n and not at % w and not any(held[at:at + w]) and not any(taken[at:at + w]):
                    run = at if run is None else run
                    taken[at:at + w] = b'\1' * w
                elif run is not None:
                    count = (at - run) // w
                    new.append((img.base + run, at - run, t if count == 1 else '%s[%d]' % (t, count)))
                    run = None

        def row(a, z, typ, accessed):
            r = {'address': {'segment': seg, 'address': '0x%x' % a}, 'size': '0x%x' % z, 'type': typ,
                 'name': 'data_%08x' % a, 'name_kind': 'placeholder'}
            flag = refs[seg].writable(a, z, False) if seg in refs else None
            if flag is not None:
                r['writable'] = flag
            if accessed:
                r['accessed'] = True
            return r
        out = []
        for r in mine:
            a, z = int(r['address']['address'], 16) - img.base, int(r['size'], 16)
            if solid(r) or not any(taken[a:a + z]):
                out.append(r)
                continue
            k = a
            while k < a + z:        # what is left of the placeholder on either side of the decoded objects
                e = k
                while e < a + z and taken[e] == taken[k]:
                    e += 1
                if not taken[k]:
                    out.append(dict(r, address={'segment': seg, 'address': '0x%x' % (img.base + k)}, size='0x%x' % (e - k),
                                    type='%s[%d]' % (r['type'].partition('[')[0], e - k), name='data_%08x' % (img.base + k)))
                k = e
        out += [row(a, z, typ, not typ.startswith('void')) for a, z, typ in new]
        doc['data'] = sorted(rest + out, key=lambda r: (r['address']['segment'], int(r['address']['address'], 16)))
    return fields
