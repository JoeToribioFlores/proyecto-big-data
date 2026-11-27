"""Etapa 0 - Ingesta a la zona RAW (corre en la máquina que recibe las capturas).

Hace lo que haría un sensor del SOC que rota sus capturas (tcpdump -C):
  1. Extrae los .pcap del zip original (si se pasa un zip).
  2. Calcula SHA-256 de cada pcap original (linaje / integridad).
  3. Trocea cada pcap en partes de ~32 MB respetando los límites de paquete
     y las comprime con gzip -> raw/pcap/capture_id=<id>/part-NNNNN.pcap.gz
  4. Copia los archivos de referencia (IANA, hosts y línea de tiempo CTU).
Es reanudable: si se corta, vuelve a ejecutarse y continúa donde quedó.

Uso:
  python src/00_ingest_split.py --input data.zip --data_root ./lake
  python src/00_ingest_split.py --input data.zip --data_root ./lake_sample --sample_packets 20000
Luego, para la nube:
  aws s3 sync ./lake/raw s3://<bucket>/lake/raw
"""
import argparse
import gzip
import hashlib
import json
import os
import shutil
import struct
import time
import zipfile

CAPTURE_IDS = {
    "2013-12-17_capture1.pcap": "ctu_normal_12",
    "botnet-capture-20110818-bot-2.pcap": "ctu_botnet_52",
}
HERE = os.path.dirname(os.path.abspath(__file__))
REF_DIR = os.path.join(HERE, "..", "reference")


def sha256(p, buf=8 << 20):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(buf), b""):
            h.update(b)
    return h.hexdigest()


def boundaries(pcap_path, chunk_bytes, max_packets=None):
    """Lista de (offset_inicio, offset_fin, n_paquetes) por trozo, sin leer payloads."""
    out = []
    with open(pcap_path, "rb") as f:
        gh = f.read(24)
        magic = struct.unpack("<I", gh[:4])[0]
        e = "<" if magic in (0xA1B2C3D4, 0xA1B23C4D) else ">"
        rec = struct.Struct(e + "IIII")
        start, pos, n, total = 24, 24, 0, 0
        while True:
            h = f.read(16)
            if len(h) < 16:
                break
            incl = rec.unpack(h)[2]
            f.seek(incl, 1)
            pos += 16 + incl
            n += 1
            total += 1
            if pos - start >= chunk_bytes:
                out.append((start, pos, n))
                start, n = pos, 0
            if max_packets and total >= max_packets:
                break
        if n:
            out.append((start, pos, n))
    return gh, out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", nargs="+", required=True, help="data.zip y/o archivos .pcap")
    ap.add_argument("--data_root", default="./lake")
    ap.add_argument("--work_dir", default="./_work_extract")
    ap.add_argument("--chunk_mb", type=int, default=32)
    ap.add_argument("--sample_packets", type=int, default=0, help="solo los N primeros paquetes (datos de muestra)")
    ap.add_argument("--max_seconds", type=int, default=0, help="detenerse tras N s (reanudable)")
    ap.add_argument("--iana_csv", default=None, help="ruta a service-names-port-numbers.csv")
    a = ap.parse_args()
    t0 = time.time()

    pcaps = []
    for inp in a.input:
        if inp.lower().endswith(".zip"):
            with zipfile.ZipFile(inp) as z:
                for m in z.namelist():
                    base = os.path.basename(m)
                    if base in CAPTURE_IDS:
                        dest = os.path.join(a.work_dir, base)
                        if not os.path.exists(dest) or os.path.getsize(dest) != z.getinfo(m).file_size:
                            os.makedirs(a.work_dir, exist_ok=True)
                            print("Extrayendo", m)
                            with z.open(m) as src, open(dest, "wb") as dst:
                                shutil.copyfileobj(src, dst, 16 << 20)
                        pcaps.append(dest)
        else:
            pcaps.append(inp)

    raw = os.path.join(a.data_root, "raw", "pcap")
    for p in pcaps:
        cid = CAPTURE_IDS.get(os.path.basename(p))
        if cid is None:
            print("Archivo no reconocido, se omite:", p)
            continue
        outdir = os.path.join(raw, f"capture_id={cid}")
        os.makedirs(outdir, exist_ok=True)
        man_path = os.path.join(a.data_root, "raw", "manifests", f"manifest_{cid}.json")
        os.makedirs(os.path.dirname(man_path), exist_ok=True)
        if os.path.exists(man_path):
            man = json.load(open(man_path))
        else:
            print("Calculando SHA-256 y límites de", p)
            gh, bnd = boundaries(p, a.chunk_mb << 20, a.sample_packets or None)
            man = {"capture_id": cid, "source_file": os.path.basename(p),
                   "source_bytes": os.path.getsize(p), "sha256": sha256(p),
                   "global_header_hex": gh.hex(), "chunks": bnd,
                   "packets": sum(c[2] for c in bnd),
                   "sample": bool(a.sample_packets)}
            json.dump(man, open(man_path, "w"), indent=1)
        gh = bytes.fromhex(man["global_header_hex"])
        with open(p, "rb") as f:
            for i, (s, e, n) in enumerate(man["chunks"]):
                out = os.path.join(outdir, f"part-{i:05d}.pcap.gz")
                if os.path.exists(out):
                    continue
                if a.max_seconds and time.time() - t0 > a.max_seconds:
                    print("Tiempo agotado; vuelva a ejecutar para continuar.")
                    return
                f.seek(s)
                body = f.read(e - s)
                with gzip.open(out + ".tmp", "wb", compresslevel=1) as g:
                    g.write(gh)
                    g.write(body)
                os.replace(out + ".tmp", out)
                print(f"{cid} {out} ({n} paquetes)", flush=True)

    ref_out = os.path.join(a.data_root, "raw", "reference")
    os.makedirs(ref_out, exist_ok=True)
    for fn in ("hosts_ctu.json", "capture_timeline.json"):
        shutil.copy(os.path.join(REF_DIR, fn), os.path.join(ref_out, fn))
    if a.iana_csv:
        os.makedirs(os.path.join(ref_out, "iana"), exist_ok=True)
        shutil.copy(a.iana_csv, os.path.join(ref_out, "iana", "service-names-port-numbers.csv"))
    print(f"Ingesta terminada en {time.time() - t0:.1f} s")


if __name__ == "__main__":
    main()
