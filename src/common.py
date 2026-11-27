"""Utilidades compartidas: sesión Spark, rutas del data lake y registro de métricas.

La misma base de código corre en local (JupyterLab / VM) y en AWS Glue.
El único parámetro que cambia es --data_root:
    local : ./lake
    AWS   : s3://<bucket>/lake
"""
import argparse
import json
import os
import sys
import time
from contextlib import contextmanager
from datetime import datetime, timezone

from pyspark.sql import SparkSession

# Zonas del data lake (contrato de rutas entre capas)
ZONES = {
    "raw_pcap": "raw/pcap",                 # pcap troceados .pcap.gz (inmutable)
    "raw_ref": "raw/reference",             # IANA CSV + JSON de referencia CTU
    "bronze_packets": "bronze/packets",     # 1 fila = 1 paquete (Parquet)
    "bronze_log": "bronze/_ingest_log",     # trozos ya procesados (idempotencia)
    "quarantine": "quarantine/packets",     # registros rechazados por calidad
    "silver_packets": "silver/packets_clean",
    "silver_flows": "silver/flows",
    "silver_hostwin": "silver/host_windows",
    "silver_quality": "silver/_quality",
    "gold": "gold",                         # modelo dimensional + predicciones
    "models": "models",
    "metrics": "_metrics/runs",
    "scale": "scale",                       # réplicas SOLO para escalabilidad
}


def is_glue():
    """True cuando corre como job de AWS Glue (Terraform pasa --engine glue)."""
    argv = sys.argv
    return ("--JOB_NAME" in argv) or ("--engine" in argv and argv[argv.index("--engine") + 1] == "glue")


def parse_args(extra=None):
    p = argparse.ArgumentParser()
    p.add_argument("--data_root", default=os.environ.get("DATA_ROOT", "./lake"))
    p.add_argument("--run_tag", default=os.environ.get("RUN_TAG", "local"))
    p.add_argument("--engine", default="local")
    for name, kw in (extra or {}).items():
        p.add_argument(name, **kw)
    args, _unknown = p.parse_known_args()
    args.data_root = args.data_root.rstrip("/")
    return args


def path(args, zone, *parts):
    return "/".join([args.data_root, ZONES[zone], *parts])


def spark_session(app_name):
    b = SparkSession.builder.appName(app_name)
    if not is_glue():
        b = (b.master(os.environ.get("SPARK_MASTER", "local[*]"))
              .config("spark.driver.memory", os.environ.get("SPARK_DRIVER_MEMORY", "2g"))
              .config("spark.ui.showConsoleProgress", "false"))
    b = (b.config("spark.sql.session.timeZone", "UTC")
          .config("spark.sql.sources.partitionOverwriteMode", "dynamic")
          .config("spark.sql.shuffle.partitions", os.environ.get("SHUFFLE_PARTITIONS", "16"))
          .config("spark.sql.parquet.compression.codec", "snappy"))
    spark = b.getOrCreate()
    spark.sparkContext.setLogLevel("ERROR")
    return spark


class RunLog:
    """Guarda tiempos por etapa como JSON en _metrics/runs (evidencia de ejecución)."""

    def __init__(self, spark, args, job):
        self.spark, self.args, self.job = spark, args, job
        self.t0 = time.time()
        self.stages = {}
        self.extra = {}

    @contextmanager
    def stage(self, name):
        t = time.time()
        yield
        self.stages[name] = round(time.time() - t, 2)
        print(f"[{self.job}] {name}: {self.stages[name]} s", flush=True)

    def save(self):
        rec = {
            "job": self.job,
            "run_tag": self.args.run_tag,
            "engine": "glue" if is_glue() else "local",
            "executor_cores": self.spark.sparkContext.defaultParallelism,
            "ts_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "total_s": round(time.time() - self.t0, 2),
            "stages": json.dumps(self.stages),
            "extra": json.dumps(self.extra, default=str),
        }
        self.spark.createDataFrame([rec]).coalesce(1).write.mode("append").json(
            path(self.args, "metrics"))
        print(json.dumps(rec, indent=1), flush=True)
