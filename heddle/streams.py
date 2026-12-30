"""TCP stream reassembly."""


def distance(a, b):
    """How far sequence number b is ahead of a, allowing for wraparound at 2^32."""
    return ((b - a + (1 << 31)) & 0xFFFFFFFF) - (1 << 31)


class _Side:
    """One direction of a session: the next byte expected, and segments that arrived early."""

    def __init__(self, start):
        self.next, self.held = start, {}

    def add(self, seq, data):
        if len(data) > len(self.held.get(seq, b"")):
            self.held[seq] = data

    def ready(self):
        """Take out the data that follows on, without bytes that were already delivered."""
        out = bytearray()
        while self.held:
            seq = min(self.held, key=lambda s: distance(self.next, s))
            gap = distance(self.next, seq)
            if gap > 0:
                break
            fresh = self.held.pop(seq)[-gap:]
            out += fresh
            self.next = (self.next + len(fresh)) & 0xFFFFFFFF
        return bytes(out)

    def hole(self):
        """Bytes missing before the first early segment."""
        return min(distance(self.next, s) for s in self.held) if self.held else 0

    def skip(self, n):
        self.next = (self.next + n) & 0xFFFFFFFF


def _start(packets):
    """First sequence number of one direction. Without a SYN, early packets may be out of order."""
    for p in packets:
        if p.flags & 2:
            return (p.seq + 1) & 0xFFFFFFFF
    first = packets[0].seq
    return (first + min(distance(first, p.seq) for p in packets[:50])) & 0xFFFFFFFF


def reassemble(packets, local, limit):
    """Put payloads in order. Returns ([[direction, bytes, missing before it]], truncated)."""
    out, size, cut = [], 0, False
    tcp = "tcp" in packets[0].protos
    way_of = lambda p: "out" if (p.src, p.sport) == local else "in"

    def emit(way, data, missing=0):
        nonlocal size, cut
        if size + len(data) > limit:
            data, cut = data[:limit - size], True
        size += len(data)
        if data or missing:
            if tcp and not missing and out and out[-1][0] == way:
                out[-1][1] += data
            else:
                out.append([way, bytearray(data), missing])

    if not tcp:
        for p in packets:
            emit(way_of(p), p.data[p.pay:p.end])
            if cut:
                break
        return [[w, bytes(b), m] for w, b, m in out], cut

    sides = {}
    for way in ("in", "out"):
        mine = [p for p in packets if way_of(p) == way]
        if mine:
            sides[way] = _Side(_start(mine))

    def give_up(way):
        """Report the next missing range, then the data after it."""
        side, n = sides[way], sides[way].hole()
        side.skip(n)
        emit(way, side.ready(), n)

    for p in packets:
        way = way_of(p)
        other = "in" if way == "out" else "out"
        # An acknowledgment proves the other computer got bytes that this capture missed.
        # Saying so now, not at the end, keeps requests and replies in the right order.
        if p.flags & 16 and other in sides:
            side = sides[other]
            while side.held and distance(side.next, p.ack) >= side.hole() > 0 and not cut:
                give_up(other)
        data = p.data[p.pay:p.end]
        if data:
            sides[way].add((p.seq + (1 if p.flags & 2 else 0)) & 0xFFFFFFFF, data)
            emit(way, sides[way].ready())
        if cut:
            break
    for way, side in sides.items():
        while side.held and not cut:
            give_up(way)
    return [[w, bytes(b), m] for w, b, m in out], cut
