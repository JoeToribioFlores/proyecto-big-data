"""Parser de PCAP y PCAPNG en Python puro (sin dependencias).

Contrato de la capa bronze: cada paquete se convierte en una tupla con el
esquema BRONZE_FIELDS. No depende de Spark, por lo que se puede reutilizar
con otro motor (pandas, Dask, Flink) sin cambios.
"""
import socket
import struct

PCAP_MAGIC_LE = (0xA1B2C3D4, 0xA1B23C4D)
PCAP_MAGIC_BE = (0xD4C3B2A1, 0x4D3CB2A1)
NANO_MAGIC = (0xA1B23C4D, 0x4D3CB2A1)

# Orden de los campos que devuelve parse_packet (después de los metadatos)
BRONZE_FIELDS = [
    "eth_type", "src_ip", "dst_ip", "ip_proto", "ip_ttl", "ip_id", "ip_len",
    "ip_frag", "src_port", "dst_port", "tcp_flags", "tcp_window",
    "icmp_type", "icmp_code", "payload_len",
]

_ETH = struct.Struct("!H")
_IPV4 = struct.Struct("!BBHHHBBH4s4s")
_PORTS = struct.Struct("!HH")
_TCP = struct.Struct("!HHIIBBH")
_UDP = struct.Struct("!HHH")


def read_global_header(data):
    """Devuelve (endian, nano, linktype, snaplen)."""
    magic = struct.unpack("<I", data[:4])[0]
    if magic in PCAP_MAGIC_LE:
        e = "<"
    elif magic in PCAP_MAGIC_BE:
        e = ">"
    else:
        raise ValueError("No es un archivo pcap clásico (magic %x)" % magic)
    nano = magic in NANO_MAGIC
    snaplen, linktype = struct.unpack(e + "II", data[16:24])
    return e, nano, linktype, snaplen


def iter_pcap_records(data, max_header_bytes=128):
    """Itera (indice, ts_epoch, orig_len, cap_len, cabecera_bytes) sobre un pcap clásico en memoria."""
    for idx, ts, orig, incl, hdr, _lt in _iter_pcap(data, max_header_bytes):
        yield idx, ts, orig, incl, hdr


def _iter_pcap(data, max_header_bytes):
    e, nano, linktype, _snap = read_global_header(data)
    rec = struct.Struct(e + "IIII")
    div = 1e9 if nano else 1e6
    off, n, idx = 24, len(data), 0
    while off + 16 <= n:
        ts_s, ts_f, incl, orig = rec.unpack_from(data, off)
        off += 16
        if off + incl > n:  # registro truncado al final del archivo
            break
        yield idx, ts_s + ts_f / div, orig, incl, bytes(data[off:off + min(incl, max_header_bytes)]), linktype
        off += incl
        idx += 1


def _iter_pcapng(data, max_header_bytes):
    """Lector mínimo de pcapng (formato por defecto de Wireshark): bloques SHB, IDB, EPB y SPB."""
    off, n, idx = 0, len(data), 0
    e = "<"
    ifaces = []  # (linktype, divisor de tiempo)
    while off + 12 <= n:
        btype = struct.unpack_from(e + "I", data, off)[0]
        if btype == 0x0A0D0D0A:  # Section Header Block: define el orden de bytes
            bom = struct.unpack_from("<I", data, off + 8)[0]
            e = "<" if bom == 0x1A2B3C4D else ">"
            ifaces = []
        blen = struct.unpack_from(e + "I", data, off + 4)[0]
        if blen < 12 or off + blen > n:
            break
        body = off + 8
        if btype == 0x00000001:  # Interface Description Block
            linktype = struct.unpack_from(e + "H", data, body)[0]
            div = 1e6
            opt, end = body + 8, off + blen - 4
            while opt + 4 <= end:
                code, olen = struct.unpack_from(e + "HH", data, opt)
                if code == 0:
                    break
                if code == 9 and olen >= 1:  # if_tsresol
                    v = data[opt + 4]
                    div = float(2 ** (v & 0x7F)) if v & 0x80 else float(10 ** v)
                opt += 4 + olen + ((4 - olen % 4) % 4)
            ifaces.append((linktype, div))
        elif btype == 0x00000006:  # Enhanced Packet Block
            if_id, ts_hi, ts_lo, incl, orig = struct.unpack_from(e + "IIIII", data, body)
            linktype, div = ifaces[if_id] if if_id < len(ifaces) else (1, 1e6)
            p0 = body + 20
            yield idx, ((ts_hi << 32) | ts_lo) / div, orig, incl, bytes(data[p0:p0 + min(incl, max_header_bytes)]), linktype
            idx += 1
        elif btype == 0x00000003:  # Simple Packet Block (sin marca de tiempo)
            orig = struct.unpack_from(e + "I", data, body)[0]
            incl = min(orig, blen - 16)
            linktype = ifaces[0][0] if ifaces else 1
            p0 = body + 4
            yield idx, 0.0, orig, incl, bytes(data[p0:p0 + min(incl, max_header_bytes)]), linktype
            idx += 1
        off += blen


def is_pcapng(data):
    return len(data) >= 4 and struct.unpack_from("<I", data, 0)[0] == 0x0A0D0D0A


def iter_records(data, max_header_bytes=128):
    """Itera (indice, ts, orig_len, cap_len, cabecera, linktype) sobre un pcap o pcapng en memoria."""
    if is_pcapng(data):
        yield from _iter_pcapng(data, max_header_bytes)
    else:
        yield from _iter_pcap(data, max_header_bytes)


def _link_offset(buf, linktype):
    """Devuelve (ethertype, desplazamiento de la cabecera IP) según el tipo de enlace."""
    if linktype == 1:  # Ethernet
        if len(buf) < 14:
            return None, None
        et, off = _ETH.unpack_from(buf, 12)[0], 14
        if et == 0x8100 and len(buf) >= 18:  # VLAN
            et, off = _ETH.unpack_from(buf, 16)[0], 18
        return et, off
    if linktype == 113 and len(buf) >= 16:  # Linux cooked capture (tcpdump -i any)
        return _ETH.unpack_from(buf, 14)[0], 16
    if linktype == 276 and len(buf) >= 20:  # Linux cooked capture v2
        return _ETH.unpack_from(buf, 0)[0], 20
    if linktype in (101, 12, 14, 228) and len(buf) >= 1:  # IP crudo
        return (0x0800 if buf[0] >> 4 == 4 else None), 0
    return None, None


def parse_packet(buf, linktype=1):
    """Decodifica Ethernet/SLL/IP crudo + IPv4/TCP/UDP/ICMP. Campos no aplicables -> None."""
    eth_type = src = dst = proto = ttl = ip_id = ip_len = frag = None
    sport = dport = flags = win = itype = icode = plen = None
    try:
        eth_type, off = _link_offset(buf, linktype)
        if eth_type is None:
            return (eth_type, src, dst, proto, ttl, ip_id, ip_len, frag, sport,
                    dport, flags, win, itype, icode, plen)
        if eth_type == 0x0800 and len(buf) >= off + 20:
            vihl, _tos, ip_len, ip_id, fl_off, ttl, proto, _ck, s, d = _IPV4.unpack_from(buf, off)
            ihl = (vihl & 0x0F) * 4
            src = socket.inet_ntoa(s)
            dst = socket.inet_ntoa(d)
            frag = bool(fl_off & 0x2000) or (fl_off & 0x1FFF) > 0
            l4 = off + ihl
            if proto == 6 and len(buf) >= l4 + 20:
                sport, dport, _seq, _ack, doff, flags, win = _TCP.unpack_from(buf, l4)
                plen = max(ip_len - ihl - (doff >> 4) * 4, 0)
            elif proto == 17 and len(buf) >= l4 + 8:
                sport, dport, ulen = _UDP.unpack_from(buf, l4)
                plen = max(ulen - 8, 0)
            elif proto == 1 and len(buf) >= l4 + 2:
                itype, icode = buf[l4], buf[l4 + 1]
                plen = max(ip_len - ihl - 8, 0)
            else:
                plen = max(ip_len - ihl, 0)
    except struct.error:
        pass
    return (eth_type, src, dst, proto, ttl, ip_id, ip_len, frag, sport, dport,
            flags, win, itype, icode, plen)
