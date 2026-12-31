# Minimal QR encoder for console output. Byte mode, versions 3-4, ECC M.

_EXP = [0] * 512
_LOG = [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _EXP[_i] = _EXP[_i - 255]


def _mul(a, b):
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def _rs_generator(nsym):
    g = [1]
    for i in range(nsym):
        ng = [0] * (len(g) + 1)
        for j, coef in enumerate(g):
            ng[j] ^= coef
            ng[j + 1] ^= _mul(coef, _EXP[i])
        g = ng
    return g


def _rs_encode(data, nsym):
    gen = _rs_generator(nsym)
    res = list(data) + [0] * nsym
    for i in range(len(data)):
        coef = res[i]
        if coef == 0:
            continue
        for j in range(1, len(gen)):
            res[i + j] ^= _mul(gen[j], coef)
    return res[-nsym:]


# version, size, data codewords, ec codewords, alignment centers
_VERSIONS = {
    3: (29, 44, 26, (6, 22)),
    4: (33, 64, 36, (6, 26)),
}


def _bits_to_codewords(bits, nbytes):
    while len(bits) < nbytes * 8:
        bits.append(0)
    out = []
    for i in range(nbytes):
        v = 0
        for b in bits[i * 8 : i * 8 + 8]:
            v = (v << 1) | b
        out.append(v)
    return out


def _encode_data(payload, data_cw):
    data = payload.encode("utf-8") if isinstance(payload, str) else payload
    bits = [0, 1, 0, 0]
    n = len(data)
    for i in range(7, -1, -1):
        bits.append((n >> i) & 1)
    for byte in data:
        for i in range(7, -1, -1):
            bits.append((byte >> i) & 1)
    capacity = data_cw * 8
    if len(bits) > capacity:
        raise ValueError("payload too long")
    for _ in range(min(4, capacity - len(bits))):
        bits.append(0)
    while len(bits) % 8:
        bits.append(0)
    codewords = _bits_to_codewords(bits, len(bits) // 8)
    pad = 0xEC
    while len(codewords) < data_cw:
        codewords.append(pad)
        pad = 0x11 if pad == 0xEC else 0xEC
    return codewords


def _mask_fn(mask, x, y):
    if mask == 0:
        return (x + y) % 2 == 0
    if mask == 1:
        return y % 2 == 0
    if mask == 2:
        return x % 3 == 0
    if mask == 3:
        return (x + y) % 3 == 0
    if mask == 4:
        return (y // 2 + x // 3) % 2 == 0
    if mask == 5:
        return (x * y) % 2 + (x * y) % 3 == 0
    if mask == 6:
        return ((x * y) % 2 + (x * y) % 3) % 2 == 0
    return ((x + y) % 2 + (x * y) % 3) % 2 == 0


def _format_bits(mask):
    # ECC M = 0b00, then mask, BCH, XOR 0x5412
    data = (0b00 << 3) | mask
    rem = data << 10
    for i in range(14, 9, -1):
        if (rem >> i) & 1:
            rem ^= 0x537 << (i - 10)
    return ((data << 10) | rem) ^ 0x5412


def _place_finders(mod, reserved, size):
    for ox, oy in ((0, 0), (size - 7, 0), (0, size - 7)):
        for y in range(-1, 8):
            for x in range(-1, 8):
                xx, yy = ox + x, oy + y
                if 0 <= xx < size and 0 <= yy < size:
                    reserved[yy][xx] = True
                    dark = 0 <= x <= 6 and 0 <= y <= 6 and (x in (0, 6) or y in (0, 6) or (2 <= x <= 4 and 2 <= y <= 4))
                    mod[yy][xx] = dark


def _place_align(mod, reserved, centers):
    size = len(mod)
    for cy in centers:
        for cx in centers:
            if (cx < 8 and cy < 8) or (cx > size - 9 and cy < 8) or (cx < 8 and cy > size - 9):
                continue
            for y in range(cy - 2, cy + 3):
                for x in range(cx - 2, cx + 3):
                    reserved[y][x] = True
                    mod[y][x] = max(abs(x - cx), abs(y - cy)) != 1


def _reserve_format(reserved, size):
    for i in range(9):
        reserved[8][i] = True
        reserved[i][8] = True
    for i in range(8):
        reserved[8][size - 1 - i] = True
        reserved[size - 1 - i][8] = True
    reserved[size - 8][8] = True


def _draw_format(mod, mask):
    size = len(mod)
    bits = _format_bits(mask)
    coords = []
    for i in range(6):
        coords.append((8, i))
    coords.append((8, 7))
    coords.append((8, 8))
    coords.append((7, 8))
    for i in range(5, -1, -1):
        coords.append((i, 8))
    for i, (x, y) in enumerate(coords):
        mod[y][x] = ((bits >> i) & 1) == 1
    for i in range(8):
        mod[size - 1 - i][8] = ((bits >> i) & 1) == 1
    for i in range(8):
        mod[8][size - 8 + i] = ((bits >> (7 + i)) & 1) == 1
    mod[size - 8][8] = True


def _place_data(mod, reserved, codewords, mask):
    size = len(mod)
    bits = bytearray(len(codewords) * 8)
    nbit = 0
    for cw in codewords:
        for i in range(7, -1, -1):
            bits[nbit] = (cw >> i) & 1
            nbit += 1
    idx = 0
    upward = True
    x = size - 1
    while x > 0:
        if x == 6:
            x -= 1
        ys = range(size - 1, -1, -1) if upward else range(size)
        for y in ys:
            for dx in (0, 1):
                xx = x - dx
                if reserved[y][xx]:
                    continue
                bit = bits[idx] if idx < len(bits) else 0
                idx += 1
                if _mask_fn(mask, xx, y):
                    bit ^= 1
                mod[y][xx] = bit == 1
        upward = not upward
        x -= 2


def _penalty(mod):
    size = len(mod)
    score = 0
    for y in range(size):
        run = 1
        for x in range(1, size):
            if mod[y][x] == mod[y][x - 1]:
                run += 1
            else:
                if run >= 5:
                    score += 3 + (run - 5)
                run = 1
        if run >= 5:
            score += 3 + (run - 5)
    for x in range(size):
        run = 1
        for y in range(1, size):
            if mod[y][x] == mod[y - 1][x]:
                run += 1
            else:
                if run >= 5:
                    score += 3 + (run - 5)
                run = 1
        if run >= 5:
            score += 3 + (run - 5)
    for y in range(size - 1):
        for x in range(size - 1):
            if mod[y][x] == mod[y][x + 1] == mod[y + 1][x] == mod[y + 1][x + 1]:
                score += 3
    pattern = (True, False, True, True, True, False, True, False, False, False, False)
    pattern2 = (False, False, False, False, True, False, True, True, True, False, True)
    for y in range(size):
        row = tuple(mod[y])
        for x in range(size - 10):
            chunk = row[x : x + 11]
            if chunk == pattern or chunk == pattern2:
                score += 40
    for x in range(size):
        col = tuple(mod[y][x] for y in range(size))
        for y in range(size - 10):
            chunk = col[y : y + 11]
            if chunk == pattern or chunk == pattern2:
                score += 40
    dark = sum(1 for y in range(size) for x in range(size) if mod[y][x])
    percent = dark * 100 // (size * size)
    score += abs(percent - 50) // 5 * 10
    return score


def make_matrix(payload):
    raw = payload.encode("utf-8") if isinstance(payload, str) else payload
    version = 3 if len(raw) <= 42 else 4
    size, data_cw, ec_cw, centers = _VERSIONS[version]
    data = _encode_data(raw, data_cw)
    codewords = data + _rs_encode(data, ec_cw)
    best = None
    best_score = None
    best_mask = 0
    for mask in range(8):
        mod = [[False] * size for _ in range(size)]
        reserved = [[False] * size for _ in range(size)]
        _place_finders(mod, reserved, size)
        for i in range(8, size - 8):
            reserved[6][i] = True
            reserved[i][6] = True
            mod[6][i] = i % 2 == 0
            mod[i][6] = i % 2 == 0
        _place_align(mod, reserved, centers)
        _reserve_format(reserved, size)
        mod[size - 8][8] = True
        reserved[size - 8][8] = True
        _place_data(mod, reserved, codewords, mask)
        _draw_format(mod, mask)
        score = _penalty(mod)
        if best_score is None or score < best_score:
            best_score = score
            best = mod
            best_mask = mask
        else:
            del mod
        del reserved
        try:
            import gc
            gc.collect()
        except Exception:
            pass
    return best, best_mask, version


def render_utf8(matrix, margin=2):
    size = len(matrix)
    dim = size + margin * 2
    grid = [[False] * dim for _ in range(dim)]
    for y in range(size):
        for x in range(size):
            grid[y + margin][x + margin] = matrix[y][x]
    if dim % 2:
        for row in grid:
            row.append(False)
        grid.append([False] * (dim + 1))
        dim += 1
    lines = []
    for y in range(0, dim, 2):
        chars = []
        for x in range(dim):
            top = grid[y][x]
            bot = grid[y + 1][x]
            if top and bot:
                chars.append("█")
            elif top:
                chars.append("▀")
            elif bot:
                chars.append("▄")
            else:
                chars.append(" ")
        lines.append("".join(chars))
    return lines


def wifi_payload(ssid, password):
    def esc(text):
        out = []
        for ch in text:
            if ch in "\\;,:":
                out.append("\\" + ch)
            else:
                out.append(ch)
        return "".join(out)
    return "WIFI:T:WPA;S:%s;P:%s;;" % (esc(ssid), esc(password))
