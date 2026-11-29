"""Cálculo de flujos y comportamiento por host (contrato compartido).

Lo usan el pipeline de entrenamiento (02 y 03) y la inferencia de la aplicación
web (09), para que un archivo subido se transforme exactamente igual que los
datos con los que se entrenó el modelo.
"""
from pyspark.sql import Window
from pyspark.sql import functions as F

FLOW_WINDOW = "60 seconds"
HOST_WINDOW = "10 seconds"


def load_iana(spark, csv_path):
    """Registro IANA: una fila (puerto, protocolo) -> servicio. Expande rangos cortos."""
    try:
        raw = spark.read.option("header", True).option("multiLine", True).option("escape", '"').csv(csv_path)
    except Exception:
        print("AVISO: no se encontró el CSV de IANA en", csv_path, "- servicio = 'sin_registro'")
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


def add_packet_columns(df):
    """Columnas derivadas por paquete: marca de tiempo y SYN sin ACK."""
    return (df.withColumn("ts_utc", F.to_timestamp(F.col("ts")))
              .withColumn("is_syn", ((F.col("tcp_flags").bitwiseAND(0x12)) == 0x02).cast("int")))


def build_flows(good, iana, extra_aggs=()):
    """Flujos unidireccionales por ventana de 60 s con sus variables."""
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
        *extra_aggs,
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
    fl = fl.withColumn("svc_port", F.when(F.col("ip_proto").isin(6, 17), F.least("src_port", "dst_port")))
    if iana is not None:
        fl = fl.join(F.broadcast(iana), ["svc_port", "ip_proto"], "left")
    else:
        fl = fl.withColumn("service_name", F.lit(None).cast("string")).withColumn("service_desc", F.lit(None).cast("string"))
    fl = fl.withColumn("service_name", F.coalesce("service_name",
                                                  F.when(F.col("ip_proto") == 1, "icmp").otherwise("sin_registro")))
    return fl.withColumn("flow_id", F.sha2(F.concat_ws("|", "capture_id", "src_ip", "dst_ip", "ip_proto",
                                                      "src_port", "dst_port", "window_start"), 256))


def build_host_windows(good, extra_aggs=()):
    """Comportamiento de cada host origen en ventanas de 10 s."""
    hw = good.groupBy("capture_id", "src_ip", F.window("ts_utc", HOST_WINDOW).alias("w")).agg(
        F.count("*").alias("n_pkts"), F.sum("frame_len").alias("n_bytes"),
        F.countDistinct("dst_ip").alias("n_dst_ips"),
        F.countDistinct("dst_port").alias("n_dst_ports"),
        F.sum((F.col("ip_proto") == 1).cast("int")).alias("n_icmp"),
        F.sum((F.col("ip_proto") == 17).cast("int")).alias("n_udp"),
        F.sum((F.col("ip_proto") == 6).cast("int")).alias("n_tcp"),
        F.sum("is_syn").alias("n_syn"),
        *extra_aggs)
    return hw.withColumn("window_start", F.col("w.start")).drop("w")


def add_host_context(flows, hw):
    """Agrega a cada flujo el máximo comportamiento de su host origen en ese minuto."""
    hw60 = (hw.groupBy("capture_id", "src_ip", F.date_trunc("minute", "window_start").alias("minute_ts"))
              .agg(F.max("n_dst_ips").alias("src_max_dst_ips_10s"),
                   F.max("n_dst_ports").alias("src_max_dst_ports_10s"),
                   F.max("n_pkts").alias("src_max_pkts_10s"),
                   F.max("n_syn").alias("src_max_syn_10s")))
    f = flows.withColumn("minute_ts", F.date_trunc("minute", "window_start"))
    f = f.join(hw60, ["capture_id", "src_ip", "minute_ts"], "left")
    for c in ["src_max_dst_ips_10s", "src_max_dst_ports_10s", "src_max_pkts_10s", "src_max_syn_10s"]:
        f = f.withColumn(c, F.coalesce(c, F.lit(0)))
    return f
