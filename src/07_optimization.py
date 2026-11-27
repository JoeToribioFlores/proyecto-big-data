"""Mediciones de optimización (sección 3.6). Cada prueba mide antes / después.

  A. Formato: misma consulta sobre RAW (re-parsear pcap.gz) vs BRONZE (Parquet columnar).
  B. Caché: reutilizar paquetes limpios para dos agregaciones con y sin persist(),
     y con persist() después de proyectar solo las columnas necesarias.
  C. Particionado: filtro por capture_id con y sin poda de particiones.
"""
import gzip
import re
import time

from pyspark.sql import functions as F

from common import RunLog, parse_args, path, spark_session
from pcap_parser import iter_pcap_records, parse_packet


def timed(fn, reps=1):
    best = None
    for _ in range(reps):
        t = time.time()
        fn()
        d = time.time() - t
        best = d if best is None else min(best, d)
    return round(best, 2)


def main():
    args = parse_args({"--reps": {"type": int, "default": 2},
                       "--tests": {"default": "A,B,C"}})
    spark = spark_session("07_optimization")
    log = RunLog(spark, args, "07_optimization")
    sc = spark.sparkContext
    res = {}

    # A. RAW vs Parquet: paquetes y bytes por captura y protocolo
    raw_glob = path(args, "raw_pcap", "capture_id=*", "*.pcap.gz")
    cap_re = re.compile(r"capture_id=([^/]+)/")

    def from_raw():
        def f(it):
            for p, c in it:
                cid = cap_re.search(p).group(1)
                for _i, _ts, orig, _incl, hdr in iter_pcap_records(gzip.decompress(c)):
                    yield ((cid, parse_packet(hdr)[3]), (1, orig))
        sc.binaryFiles(raw_glob).mapPartitions(f) \
          .reduceByKey(lambda a, b: (a[0] + b[0], a[1] + b[1])).collect()

    def from_parquet():
        (spark.read.parquet(path(args, "bronze_packets"))
              .groupBy("capture_id", "ip_proto").agg(F.count("*"), F.sum("frame_len")).collect())

    tests = args.tests.split(",")
    if "A" in tests:
        res["A_consulta_raw_pcap_s"] = timed(from_raw, 1)
        res["A_consulta_parquet_s"] = timed(from_parquet, args.reps)

    # B. caché de paquetes limpios reutilizados por dos agregaciones
    def two_aggs(persist, project=False):
        pk = spark.read.parquet(path(args, "bronze_packets")).where("eth_type = 2048")
        if project:  # solo las columnas que usan las agregaciones (menos memoria en caché)
            pk = pk.select("capture_id", "ts", "src_ip", "dst_ip", "ip_proto", "ip_id", "src_port",
                           "dst_port", "frame_len", "tcp_flags", "icmp_type", "icmp_code")
        pk = pk \
                  .withColumn("ts_utc", F.to_timestamp("ts")) \
                  .dropDuplicates(["capture_id", "ts", "src_ip", "dst_ip", "ip_proto", "ip_id",
                                   "src_port", "dst_port", "frame_len", "tcp_flags", "icmp_type", "icmp_code"])
        if persist:
            pk = pk.persist()
        pk.groupBy("capture_id", "src_ip", "dst_ip", "ip_proto", "src_port", "dst_port",
                   F.window("ts_utc", "60 seconds")).count().write.format("noop").mode("overwrite").save()
        pk.groupBy("capture_id", "src_ip", F.window("ts_utc", "10 seconds")) \
          .agg(F.countDistinct("dst_ip")).write.format("noop").mode("overwrite").save()
        if persist:
            pk.unpersist()

    if "B" in tests:
        res["B_dos_agregaciones_sin_cache_s"] = timed(lambda: two_aggs(False), args.reps)
        res["B_dos_agregaciones_con_cache_s"] = timed(lambda: two_aggs(True), args.reps)
        res["B_dos_agregaciones_cache_y_proyeccion_s"] = timed(lambda: two_aggs(True, True), args.reps)

    # C. poda de particiones (bronze está particionado por capture_id)
    tmp = path(args, "scale", "sin_particion")
    if "C" in tests:
        spark.read.parquet(path(args, "bronze_packets")).write.mode("overwrite").parquet(tmp)

    def q(src):
        spark.read.parquet(src).where("capture_id = 'ctu_normal_12'") \
             .groupBy("ip_proto").count().collect()

    if "C" in tests:
        res["C_filtro_sin_particion_s"] = timed(lambda: q(tmp), args.reps)
        res["C_filtro_con_particion_s"] = timed(lambda: q(path(args, "bronze_packets")), args.reps)

    log.extra.update(res)
    for k, v in res.items():
        print(f"{k:38s} {v}")
    log.save()


if __name__ == "__main__":
    main()
