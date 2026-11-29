"""Etapa 1 - RAW (pcap.gz, no estructurado) -> BRONZE (Parquet, 1 fila = 1 paquete).

El parseo binario se distribuye: cada trozo .pcap.gz es leído por un ejecutor
(binaryFiles) y decodificado con pcap_parser (Python puro).
Idempotente: registra los trozos ya procesados en bronze/_ingest_log.
"""
import gzip
import os
import re

from pyspark.sql import functions as F
from pyspark.sql import types as T

from common import RunLog, parse_args, path, spark_session
from pcap_parser import iter_records, parse_packet

SCHEMA = T.StructType([
    T.StructField("capture_id", T.StringType()),
    T.StructField("chunk_file", T.StringType()),
    T.StructField("pkt_index", T.IntegerType()),
    T.StructField("ts", T.DoubleType()),
    T.StructField("frame_len", T.IntegerType()),
    T.StructField("cap_len", T.IntegerType()),
    T.StructField("eth_type", T.IntegerType()),
    T.StructField("src_ip", T.StringType()),
    T.StructField("dst_ip", T.StringType()),
    T.StructField("ip_proto", T.IntegerType()),
    T.StructField("ip_ttl", T.IntegerType()),
    T.StructField("ip_id", T.IntegerType()),
    T.StructField("ip_len", T.IntegerType()),
    T.StructField("ip_frag", T.BooleanType()),
    T.StructField("src_port", T.IntegerType()),
    T.StructField("dst_port", T.IntegerType()),
    T.StructField("tcp_flags", T.IntegerType()),
    T.StructField("tcp_window", T.IntegerType()),
    T.StructField("icmp_type", T.IntegerType()),
    T.StructField("icmp_code", T.IntegerType()),
    T.StructField("payload_len", T.IntegerType()),
])

CAP_RE = re.compile(r"capture_id=([^/]+)/")


def parse_files(it):
    for fpath, content in it:
        data = gzip.decompress(content) if fpath.endswith(".gz") else content
        cid = CAP_RE.search(fpath).group(1)
        chunk = os.path.basename(fpath)
        for idx, ts, orig, incl, hdr, linktype in iter_records(data):
            yield (cid, chunk, idx, ts, orig, incl) + parse_packet(hdr, linktype)


def main():
    args = parse_args({"--max_files": {"type": int, "default": 0},
                       "--files_per_partition": {"type": int, "default": 1}})
    spark = spark_session("01_bronze_packets")
    log = RunLog(spark, args, "01_bronze_packets")
    sc = spark.sparkContext
    hconf = sc._jsc.hadoopConfiguration()

    raw_glob = path(args, "raw_pcap", "capture_id=*", "*.pcap.gz")
    jpath = sc._jvm.org.apache.hadoop.fs.Path(raw_glob)
    fs = jpath.getFileSystem(hconf)
    statuses = fs.globStatus(jpath) or []
    all_files = sorted(str(s.getPath()) for s in statuses)

    done = set()
    try:
        done = {r.chunk_path for r in spark.read.json(path(args, "bronze_log")).collect()}
    except Exception:
        pass
    todo = [f for f in all_files if f not in done]
    if args.max_files:
        todo = todo[:args.max_files]
    log.extra.update(files_total=len(all_files), files_done_before=len(done), files_this_run=len(todo))
    if not todo:
        print("No hay trozos nuevos que procesar.")
        log.save()
        return

    with log.stage("parse_and_write"):
        rdd = sc.binaryFiles(",".join(todo), minPartitions=max(1, len(todo) // args.files_per_partition))
        df = spark.createDataFrame(rdd.mapPartitions(parse_files), SCHEMA)
        df = df.withColumn("ingest_ts", F.current_timestamp())
        (df.write.mode("append").partitionBy("capture_id")
           .parquet(path(args, "bronze_packets")))

    spark.createDataFrame([(f,) for f in todo], "chunk_path string") \
        .coalesce(1).write.mode("append").json(path(args, "bronze_log"))

    with log.stage("count_bronze"):
        n = spark.read.parquet(path(args, "bronze_packets")).count()
    log.extra["bronze_rows_total"] = n
    log.save()


if __name__ == "__main__":
    main()
