"""Etapa 2 - BRONZE -> SILVER: calidad, limpieza, integración y características.

Salidas:
  silver/packets_clean   paquetes IPv4 válidos, sin duplicados, con fase y etiqueta
  silver/flows           flujos unidireccionales por ventana de 60 s (unidad del modelo)
  silver/host_windows    comportamiento por host cada 10 s (reglas del SOC y KPIs)
  silver/_quality        resultado de las reglas de calidad
  quarantine/packets     registros rechazados
Integra 3 fuentes: pcap (no estructurado), registro IANA de puertos (CSV
estructurado) y referencia CTU de hosts/fases (JSON semiestructurado).
"""
import json

from pyspark.sql import functions as F

import features
from common import RunLog, parse_args, path, spark_session


def load_reference(spark, args):
    hosts = (spark.read.option("multiline", True)
             .json(path(args, "raw_ref", "hosts_ctu.json"))
             .select("ip", "capture_id", "role", "host_name"))
    txt = spark.read.text(path(args, "raw_ref", "capture_timeline.json"), wholetext=True).first()[0]
    tl = json.loads(txt)
    phases, windows = [], []
    for cid, d in tl.items():
        windows.append((cid, d["ventana_valida_utc"][0], d["ventana_valida_utc"][1]))
        for ph in d["fases"]:
            phases.append((cid, ph["fase"], ph["inicio_utc"], ph["fin_utc"], ph["etiqueta"]))
    phases = (spark.createDataFrame(phases, "capture_id string, fase string, ini string, fin string, etiqueta int")
              .withColumn("ini", F.to_timestamp("ini")).withColumn("fin", F.to_timestamp("fin")))
    windows = (spark.createDataFrame(windows, "capture_id string, v_ini string, v_fin string")
               .withColumn("v_ini", F.to_timestamp("v_ini")).withColumn("v_fin", F.to_timestamp("v_fin")))
    return hosts, phases, windows


def load_iana(spark, args):
    return features.load_iana(spark, path(args, "raw_ref", "iana", "service-names-port-numbers.csv"))


def main():
    args = parse_args({"--source_zone": {"default": "bronze_packets"},
                       "--source_path": {"default": None},
                       "--output_suffix": {"default": ""}})
    spark = spark_session("02_silver_flows")
    log = RunLog(spark, args, "02_silver_flows")
    suf = args.output_suffix
    src_path = args.source_path or path(args, args.source_zone)

    hosts, phases, windows = load_reference(spark, args)
    iana = load_iana(spark, args)

    bronze = spark.read.parquet(src_path)
    with log.stage("quality_rules"):
        b = (bronze.join(F.broadcast(windows), "capture_id", "left")
                   .withColumn("ts_utc", F.to_timestamp(F.col("ts"))))
        rules = {
            "r1_es_ipv4": (F.col("eth_type") == 0x0800) & F.col("src_ip").isNotNull() & F.col("dst_ip").isNotNull(),
            "r2_ts_en_ventana": F.col("ts_utc").between(F.col("v_ini"), F.col("v_fin")),
            "r3_longitud_coherente": (F.col("frame_len") >= 14) & (F.col("frame_len") <= 65535)
                                     & (F.col("ip_len").isNull() | (F.col("ip_len") <= F.col("frame_len") - 14)),
            "r4_puertos_validos": F.col("ip_proto").isNull() | ~F.col("ip_proto").isin(6, 17)
                                  | (F.col("src_port").between(0, 65535) & F.col("dst_port").between(0, 65535)),
        }
        for name, cond in rules.items():
            b = b.withColumn(name, F.coalesce(cond, F.lit(False)))
        b = b.withColumn("es_valido", F.col("r1_es_ipv4") & F.col("r2_ts_en_ventana")
                         & F.col("r3_longitud_coherente") & F.col("r4_puertos_validos"))
        b.persist()
        agg = b.groupBy("capture_id").agg(
            F.count("*").alias("total"),
            *[F.sum((~F.col(r)).cast("int")).alias("falla_" + r) for r in rules],
            F.sum(F.col("es_valido").cast("int")).alias("validos"),
            *[F.round(100 * F.avg(F.col(c).isNotNull().cast("int")), 3).alias("completitud_" + c)
              for c in ["src_ip", "dst_ip", "ip_proto", "ts"]],
        )
        (b.where(~F.col("es_valido")).drop("v_ini", "v_fin")
           .write.mode("overwrite").partitionBy("capture_id").parquet(path(args, "quarantine") + suf))

    with log.stage("clean_dedup_enrich"):
        good = b.where("es_valido").drop(*rules.keys(), "es_valido", "v_ini", "v_fin")
        before_by = good.groupBy("capture_id").agg(F.count("*").alias("validos_antes_dedup"))
        # duplicado = misma trama capturada dos veces (mismo instante en microsegundos y mismas cabeceras)
        good = good.dropDuplicates(["capture_id", "ts", "src_ip", "dst_ip", "ip_proto", "ip_id",
                                    "src_port", "dst_port", "frame_len", "tcp_flags",
                                    "icmp_type", "icmp_code"])
        # fase de la captura (join por rango de tiempo, tabla pequeña -> broadcast)
        good = (good.join(F.broadcast(phases), (good.capture_id == phases.capture_id)
                          & (good.ts_utc >= phases.ini) & (good.ts_utc < phases.fin), "left")
                    .drop(phases.capture_id).drop("ini", "fin"))
        roles = hosts.select(F.col("ip").alias("h_ip"), F.col("capture_id").alias("h_cap"), F.col("role"))
        good = (good.join(F.broadcast(roles.withColumnRenamed("role", "src_role")),
                          (good.src_ip == F.col("h_ip")) & (good.capture_id == F.col("h_cap")), "left")
                    .drop("h_ip", "h_cap")
                    .join(F.broadcast(roles.withColumnRenamed("role", "dst_role")),
                          (good.dst_ip == F.col("h_ip")) & (good.capture_id == F.col("h_cap")), "left")
                    .drop("h_ip", "h_cap"))
        involves_bot = (F.col("src_role") == "infectado") | (F.col("dst_role") == "infectado")
        good = good.withColumn(
            "label",
            F.when(F.col("capture_id") == "ctu_normal_12", F.lit(0))
             .when(involves_bot, F.col("etiqueta"))
             .otherwise(F.lit(None).cast("int")))
        good = good.withColumn("is_syn", ((F.col("tcp_flags").bitwiseAND(0x12)) == 0x02).cast("int"))
        good.persist()
        after_by = good.groupBy("capture_id").agg(F.count("*").alias("limpios"))
    quality = (agg.join(before_by, "capture_id").join(after_by, "capture_id")
                  .withColumn("duplicados_eliminados", F.col("validos_antes_dedup") - F.col("limpios"))
                  .withColumn("pct_rechazado", F.round(100 * (1 - F.col("validos") / F.col("total")), 4)))
    quality.coalesce(1).write.mode("overwrite").json(path(args, "silver_quality") + suf)
    b.unpersist()

    with log.stage("write_packets_clean"):
        (good.drop("chunk_file", "pkt_index", "ingest_ts")
             .write.mode("overwrite").partitionBy("capture_id")
             .parquet(path(args, "silver_packets") + suf))

    with log.stage("flows"):
        fl = features.build_flows(good, iana, extra_aggs=(
            F.first("fase", ignorenulls=True).alias("fase"),
            F.first("src_role", ignorenulls=True).alias("src_role"),
            F.first("dst_role", ignorenulls=True).alias("dst_role"),
            F.max("label").alias("label")))
        fl.write.mode("overwrite").partitionBy("capture_id").parquet(path(args, "silver_flows") + suf)

    with log.stage("host_windows"):
        hw = features.build_host_windows(good, extra_aggs=(
            F.first("src_role", ignorenulls=True).alias("src_role"),
            F.first("fase", ignorenulls=True).alias("fase"),
            F.max("label").alias("label")))
        hw.write.mode("overwrite").partitionBy("capture_id").parquet(path(args, "silver_hostwin") + suf)

    with log.stage("counts"):
        sp = spark.read.parquet(path(args, "silver_flows") + suf)
        log.extra["flows"] = sp.count()
        log.extra["flows_by_label"] = {str(r["label"]): r["count"] for r in sp.groupBy("label").count().collect()}
        log.extra["host_windows"] = spark.read.parquet(path(args, "silver_hostwin") + suf).count()
    log.extra["quality"] = [r.asDict() for r in quality.collect()]
    good.unpersist()
    log.save()


if __name__ == "__main__":
    main()
