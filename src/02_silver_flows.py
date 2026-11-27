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

from pyspark.sql import Window
from pyspark.sql import functions as F

from common import RunLog, parse_args, path, spark_session

FLOW_WINDOW = "60 seconds"
HOST_WINDOW = "10 seconds"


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
    """Registro IANA: una fila (puerto, protocolo) -> servicio. Expande rangos cortos."""
    p = path(args, "raw_ref", "iana", "service-names-port-numbers.csv")
    try:
        raw = spark.read.option("header", True).option("multiLine", True).option("escape", '"').csv(p)
    except Exception:
        print("AVISO: no se encontró el CSV de IANA en", p, "- servicio = 'sin_registro'")
        return None
    df = (raw.select(F.trim(F.col("Service Name")).alias("service_name"),
                     F.trim(F.col("Port Number")).alias("port"),
                     F.lower(F.trim(F.col("Transport Protocol"))).alias("transport"),
                     F.col("Description").alias("service_desc"))
             .where(F.col("port").isNotNull() & F.col("transport").isin("tcp", "udp")
                    & F.col("service_name").isNotNull() & (F.col("service_name") != "")))
    df = (df.withColumn("p_ini", F.split("port", "-")[0].cast("int"))
            .withColumn("p_fin", F.coalesce(F.split("port", "-")[1].cast("int"), F.col("p_ini")))
            .where(F.col("p_fin") - F.col("p_ini") <= 100)
            .withColumn("port_num", F.explode(F.sequence("p_ini", "p_fin")))
            .withColumn("ip_proto", F.when(F.col("transport") == "tcp", 6).otherwise(17)))
    w = Window.partitionBy("port_num", "ip_proto").orderBy("service_name")
    return (df.withColumn("rn", F.row_number().over(w)).where("rn = 1")
              .select(F.col("port_num").alias("svc_port"), "ip_proto", "service_name", "service_desc"))


def port_class(c):
    return (F.when(c.isNull(), "sin_puerto")
             .when(c < 1024, "bien_conocido")
             .when(c < 49152, "registrado")
             .otherwise("dinamico"))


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
        keys = ["capture_id", "src_ip", "dst_ip", "ip_proto",
                F.coalesce("src_port", F.lit(-1)).alias("src_port"),
                F.coalesce("dst_port", F.lit(-1)).alias("dst_port"),
                F.window("ts_utc", FLOW_WINDOW).alias("w")]
        fl = good.groupBy(*keys).agg(
            F.count("*").alias("n_pkts"),
            F.sum("frame_len").alias("n_bytes"),
            F.min("ts").alias("ts_first"), F.max("ts").alias("ts_last"),
            F.avg("frame_len").alias("len_mean"), F.stddev_pop("frame_len").alias("len_std"),
            F.min("frame_len").alias("len_min"), F.max("frame_len").alias("len_max"),
            F.avg("payload_len").alias("payload_mean"),
            F.sum("is_syn").alias("n_syn"),
            F.sum(F.col("tcp_flags").bitwiseAND(0x01).cast("boolean").cast("int")).alias("n_fin"),
            F.sum(F.col("tcp_flags").bitwiseAND(0x04).cast("boolean").cast("int")).alias("n_rst"),
            F.sum(F.col("tcp_flags").bitwiseAND(0x08).cast("boolean").cast("int")).alias("n_psh"),
            F.sum(F.col("tcp_flags").bitwiseAND(0x10).cast("boolean").cast("int")).alias("n_ack"),
            F.countDistinct("icmp_type").alias("n_icmp_types"),
            F.avg("ip_ttl").alias("ttl_mean"),
            F.first("fase", ignorenulls=True).alias("fase"),
            F.first("src_role", ignorenulls=True).alias("src_role"),
            F.first("dst_role", ignorenulls=True).alias("dst_role"),
            F.max("label").alias("label"),
        )
        dur = F.col("ts_last") - F.col("ts_first")
        fl = (fl.withColumn("window_start", F.col("w.start")).drop("w")
                .withColumn("duration_s", dur)
                .withColumn("pps", F.col("n_pkts") / F.greatest(dur, F.lit(1.0)))
                .withColumn("bps", F.col("n_bytes") / F.greatest(dur, F.lit(1.0)))
                .withColumn("iat_mean", F.when(F.col("n_pkts") > 1, dur / (F.col("n_pkts") - 1)).otherwise(0.0))
                .withColumn("syn_ratio", F.col("n_syn") / F.col("n_pkts"))
                .withColumn("ack_ratio", F.col("n_ack") / F.col("n_pkts"))
                .withColumn("rst_ratio", F.col("n_rst") / F.col("n_pkts"))
                .withColumn("psh_ratio", F.col("n_psh") / F.col("n_pkts"))
                .withColumn("dst_port_class", port_class(F.when(F.col("dst_port") >= 0, F.col("dst_port"))))
                .withColumn("proto_name", F.when(F.col("ip_proto") == 6, "tcp").when(F.col("ip_proto") == 17, "udp")
                            .when(F.col("ip_proto") == 1, "icmp").otherwise("otro"))
                .withColumn("len_std", F.coalesce("len_std", F.lit(0.0)))
                .withColumn("payload_mean", F.coalesce("payload_mean", F.lit(0.0))))
        # servicio IANA: menor puerto del par (lado servidor), solo TCP/UDP
        svc_port = F.when(F.col("ip_proto").isin(6, 17), F.least("src_port", "dst_port"))
        fl = fl.withColumn("svc_port", svc_port)
        if iana is not None:
            fl = fl.join(F.broadcast(iana), ["svc_port", "ip_proto"], "left")
        else:
            fl = fl.withColumn("service_name", F.lit(None).cast("string")).withColumn("service_desc", F.lit(None).cast("string"))
        fl = fl.withColumn("service_name", F.coalesce("service_name",
                                                      F.when(F.col("ip_proto") == 1, "icmp").otherwise("sin_registro")))
        fl = fl.withColumn("flow_id", F.sha2(F.concat_ws("|", "capture_id", "src_ip", "dst_ip", "ip_proto",
                                                         "src_port", "dst_port", "window_start"), 256))
        fl.write.mode("overwrite").partitionBy("capture_id").parquet(path(args, "silver_flows") + suf)

    with log.stage("host_windows"):
        hw = good.groupBy("capture_id", "src_ip", F.window("ts_utc", HOST_WINDOW).alias("w")).agg(
            F.count("*").alias("n_pkts"), F.sum("frame_len").alias("n_bytes"),
            F.countDistinct("dst_ip").alias("n_dst_ips"),
            F.countDistinct("dst_port").alias("n_dst_ports"),
            F.sum((F.col("ip_proto") == 1).cast("int")).alias("n_icmp"),
            F.sum((F.col("ip_proto") == 17).cast("int")).alias("n_udp"),
            F.sum((F.col("ip_proto") == 6).cast("int")).alias("n_tcp"),
            F.sum("is_syn").alias("n_syn"),
            F.first("src_role", ignorenulls=True).alias("src_role"),
            F.first("fase", ignorenulls=True).alias("fase"),
            F.max("label").alias("label"))
        hw = hw.withColumn("window_start", F.col("w.start")).drop("w")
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
