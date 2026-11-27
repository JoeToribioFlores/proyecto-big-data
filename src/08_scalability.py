"""Prueba de escalabilidad (sección 3.7).

Replica el BRONZE real k veces (desplazando el tiempo k microsegundos para que
las copias no se eliminen como duplicados) en <data_root>/scale/x<k>/ y ejecuta
sobre cada réplica la etapa SILVER completa (calidad, limpieza, joins y
agregaciones). Las réplicas solo miden rendimiento: no alimentan el análisis
ni el modelo (viven fuera de bronze/silver/gold).

Uso:  python src/08_scalability.py --data_root ./lake --factors 1,2,5,10
"""
import importlib
import json
import os
import sys
import threading
import time

from pyspark.sql import functions as F

from common import RunLog, is_glue, parse_args, path, spark_session


class PeakMem(threading.Thread):
    """Muestrea la memoria RSS de los procesos java/python (solo modo local)."""

    def __init__(self):
        super().__init__(daemon=True)
        self.peak, self.stop = 0, False

    def run(self):
        try:
            import psutil
        except ImportError:
            return
        while not self.stop:
            tot = 0
            for p in psutil.process_iter(["name", "memory_info"]):
                if p.info["name"] in ("java", "python3", "python") and p.info["memory_info"]:
                    tot += p.info["memory_info"].rss
            self.peak = max(self.peak, tot)
            time.sleep(0.5)


def copy_tree(spark, src, dst):
    jvm = spark.sparkContext._jvm
    conf = spark.sparkContext._jsc.hadoopConfiguration()
    s, d = jvm.org.apache.hadoop.fs.Path(src), jvm.org.apache.hadoop.fs.Path(dst)
    jvm.org.apache.hadoop.fs.FileUtil.copy(s.getFileSystem(conf), s, d.getFileSystem(conf), d, False, True, conf)


def main():
    args = parse_args({"--factors": {"default": "1,10"}, "--keep_replicas": {"action": "store_true"}})
    spark = spark_session("08_scalability")
    bronze = spark.read.parquet(path(args, "bronze_packets"))
    base_rows = bronze.count()
    glue = is_glue()
    silver = importlib.import_module("02_silver_flows")
    summary = []
    for k in [int(x) for x in args.factors.split(",")]:
        root = f"{args.data_root}/scale/x{k}"
        t = time.time()
        rep = (bronze.crossJoin(spark.range(k).withColumnRenamed("id", "replica"))
                     .withColumn("ts", F.col("ts") + F.col("replica") * 1e-6).drop("replica"))
        rep.write.mode("overwrite").partitionBy("capture_id").parquet(f"{root}/bronze/packets")
        t_rep = time.time() - t
        copy_tree(spark, path(args, "raw_ref"), f"{root}/raw/reference")

        mon = PeakMem()
        mon.start()
        sys.argv = [sys.argv[0], "--data_root", root, "--run_tag", f"scale_x{k}"] + \
            (["--engine", "glue"] if glue else [])
        t = time.time()
        silver.main()
        t_silver = time.time() - t
        mon.stop = True
        spark.catalog.clearCache()
        rec = {"factor": k, "filas_bronze": base_rows * k, "t_replica_s": round(t_rep, 1),
               "t_silver_s": round(t_silver, 1),
               "filas_por_s": round(base_rows * k / t_silver),
               "pico_memoria_gb": round(mon.peak / 2**30, 2) if mon.peak else None,
               "nucleos": spark.sparkContext.defaultParallelism}
        summary.append(rec)
        print("ESCALABILIDAD", json.dumps(rec), flush=True)
    args.run_tag = "scalability"
    log = RunLog(spark, args, "08_scalability")
    log.extra["resultados"] = summary
    log.save()


if __name__ == "__main__":
    main()
