"""Parser de PCAP en Python puro (sin dependencias).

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
    """Itera (indice, ts_epoch, orig_len, cap_len, cabecera_bytes) sobre un pcap en memoria."""
    e, nano, _linktype, _snap = read_global_header(data)
    rec = struct.Struct(e + "IIII")
    div = 1e9 if nano else 1e6
    off, n, idx = 24, len(data), 0
    while off + 16 <= n:
        ts_s, ts_f, incl, orig = rec.unpack_from(data, off)
        off += 16
        if off + incl > n:  # registro truncado al final del archivo
            break
        yield idx, ts_s + ts_f / div, orig, incl, bytes(data[off:off + min(incl, max_header_bytes)])
        off += incl
        idx += 1


def parse_packet(buf):
    """Decodifica Ethernet/IPv4/TCP/UDP/ICMP. Campos no aplicables -> None."""
    eth_type = src = dst = proto = ttl = ip_id = ip_len = frag = None
    sport = dport = flags = win = itype = icode = plen = None
    try:
        if len(buf) < 14:
            return (eth_type, src, dst, proto, ttl, ip_id, ip_len, frag, sport,
                    dport, flags, win, itype, icode, plen)
        eth_type = _ETH.unpack_from(buf, 12)[0]
        off = 14
        if eth_type == 0x8100 and len(buf) >= 18:  # VLAN
            eth_type = _ETH.unpack_from(buf, 16)[0]
            off = 18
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
