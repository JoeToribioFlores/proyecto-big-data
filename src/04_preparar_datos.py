"""Etapa 4 - Preparación del conjunto de modelado y línea base de reglas.

Lee gold.fact_flow y escribe models/dataset, que usan todos los modelos (04a-04c):
  * variables en escala logarítmica para los conteos;
  * partición temporal por captura: 70 % inicial entrena y 30 % final prueba;
  * pesos de clase (la clase botnet es minoritaria);
  * alertas de 4 reglas de umbral típicas de un SIEM (línea base de negocio).
Se excluyen IPs, puertos exactos, TTL y tiempos absolutos, porque identifican la
red o la fecha de la captura y no el comportamiento.
"""
from pyspark.sql import functions as F

from common import RunLog, parse_args, path, spark_session
from models_common import CATEG, FEATS_NUM, LOG_COLS, RULES, metrics, write_json

ID_COLS = ["flow_id", "capture_id", "src_host_key", "time_key", "window_start", "fase", "proto_name"]


def main():
    args = parse_args({"--train_frac": {"type": float, "default": 0.7}})
    spark = spark_session("04_preparar_datos")
    log = RunLog(spark, args, "04_preparar_datos")

    df = spark.read.parquet(path(args, "gold", "fact_flow")).where(F.col("label").isNotNull())
    df = df.withColumn("label", F.col("label").cast("double"))
    for c in LOG_COLS:
        df = df.withColumn(c + "_log", F.log1p(F.col(c).cast("double")))
    df = df.fillna(0, subset=FEATS_NUM)

    ws = F.col("window_start").cast("double")
    b = df.groupBy("capture_id").agg(F.min(ws).alias("t0"), F.max(ws).alias("t1"))
    df = (df.join(F.broadcast(b), "capture_id")
            .withColumn("split", F.when(ws < F.col("t0") + args.train_frac * (F.col("t1") - F.col("t0")),
                                        "train").otherwise("test")).drop("t0", "t1"))
    cnt = {r["label"]: r["count"] for r in df.where("split='train'").groupBy("label").count().collect()}
    w_pos = cnt.get(0.0, 1) / max(cnt.get(1.0, 1), 1)
    df = df.withColumn("w", F.when(F.col("label") == 1, F.lit(w_pos)).otherwise(F.lit(1.0)))

    rule_any = None
    for name, (col, thr) in RULES.items():
        cond = F.col(col) > thr
        df = df.withColumn(name, cond.cast("int"))
        rule_any = cond if rule_any is None else (rule_any | cond)
    df = df.withColumn("alerta_regla", rule_any.cast("int"))

    keep = list(dict.fromkeys(ID_COLS + FEATS_NUM + [c for c in CATEG if c not in ID_COLS]
                              + ["label", "w", "split", "alerta_regla", *RULES.keys()]))
    with log.stage("escribir_dataset"):
        df.select(*keep).write.mode("overwrite").parquet(path(args, "models", "dataset"))

    ds = spark.read.parquet(path(args, "models", "dataset"))
    test = ds.where("split='test'")
    res = {"test": metrics(test, "alerta_regla"),
           "test_sin_icmp": metrics(test.where("proto_name != 'icmp'"), "alerta_regla")}
    write_json(spark, args, "metrics_reglas_umbral", res)
    log.extra["split_counts"] = {f"{r['split']}_{int(r['label'])}": r["count"]
                                 for r in ds.groupBy("split", "label").count().collect()}
    log.extra["reglas_umbral"] = res
    log.save()


if __name__ == "__main__":
    main()
