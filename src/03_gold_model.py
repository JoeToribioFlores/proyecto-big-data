"""Etapa 3 - SILVER -> GOLD: modelo dimensional (esquema estrella) seudonimizado.

Grano de la tabla de hechos fact_flow: un flujo unidireccional
(src, dst, protocolo, puertos) dentro de una ventana de 60 segundos.
Las IP se reemplazan por host_key = SHA-256(sal + IP). La sal se pasa con
--hash_salt (en AWS viene de Secrets Manager / parámetro del job), nunca se
guarda en el repositorio.
"""
import os

from pyspark.sql import functions as F

from common import RunLog, parse_args, path, spark_session


def host_key(col, salt):
    return F.sha2(F.concat(F.lit(salt), col), 256)


def mask_ip(col):
    # 147.32.84.165 -> 147.32.84.x  (para mostrar sin exponer el host exacto)
    return F.concat(F.regexp_extract(col, r"^(\d+\.\d+\.\d+)\.", 1), F.lit(".x"))


def main():
    args = parse_args({"--hash_salt": {"default": os.environ.get("HASH_SALT", "cambiar-esta-sal")},
                       "--hash_salt_param": {"default": None}})
    spark = spark_session("03_gold_model")
    log = RunLog(spark, args, "03_gold_model")
    salt = args.hash_salt
    if args.hash_salt_param:  # AWS: la sal vive cifrada en SSM Parameter Store
        import boto3
        salt = boto3.client("ssm").get_parameter(Name=args.hash_salt_param,
                                                 WithDecryption=True)["Parameter"]["Value"]
    flows = spark.read.parquet(path(args, "silver_flows"))
    hw = spark.read.parquet(path(args, "silver_hostwin"))
    hosts_ref = (spark.read.option("multiline", True).json(path(args, "raw_ref", "hosts_ctu.json"))
                 .select("ip", "capture_id", "role", "host_name", "os"))

    with log.stage("dims"):
        # dim_capture: desde los manifiestos de ingesta (linaje: hash del archivo original)
        man = spark.read.option("multiline", True).json(args.data_root + "/raw/manifests/manifest_*.json")
        dim_capture = man.select(
            F.col("capture_id"),
            F.sha2(F.col("capture_id"), 256).substr(1, 16).alias("capture_key"),
            F.col("source_file"), F.col("source_bytes"), F.col("packets").alias("packets_raw"),
            F.col("sha256").alias("source_sha256"),
            F.when(F.col("capture_id") == "ctu_normal_12", "Tráfico normal (CTU-Normal-12)")
             .otherwise("Botnet Rbot (CTU-Malware-Capture-Botnet-52)").alias("descripcion"))

        ips = (flows.select("capture_id", F.col("src_ip").alias("ip"))
               .union(flows.select("capture_id", F.col("dst_ip").alias("ip"))).distinct())
        dim_host = (ips.join(hosts_ref, ["ip", "capture_id"], "left")
                    .withColumn("host_key", host_key(F.concat_ws("|", "capture_id", "ip"), salt))
                    .withColumn("ip_enmascarada", mask_ip(F.col("ip")))
                    .withColumn("es_red_privada", F.col("ip").rlike(r"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)"))
                    .withColumn("es_red_monitoreada", F.col("role").isNotNull() | F.col("ip").startswith("147.32.84."))
                    .withColumn("rol", F.coalesce("role", F.lit("no_documentado")))
                    .select("host_key", "capture_id", "ip_enmascarada", "rol", "host_name", "os",
                            "es_red_privada", "es_red_monitoreada"))

        dim_service = (flows.select("service_name", "proto_name", "dst_port_class",
                                    F.coalesce("service_desc", F.lit("")).alias("service_desc"))
                       .distinct()
                       .withColumn("service_key", F.sha2(F.concat_ws("|", "service_name", "proto_name", "dst_port_class"), 256).substr(1, 16)))

        dim_time = (flows.select(F.date_trunc("minute", "window_start").alias("minute_ts")).distinct()
                    .withColumn("time_key", F.date_format("minute_ts", "yyyyMMddHHmm").cast("long"))
                    .withColumn("fecha", F.to_date("minute_ts"))
                    .withColumn("anio", F.year("minute_ts")).withColumn("hora", F.hour("minute_ts"))
                    .withColumn("minuto", F.minute("minute_ts")))

    with log.stage("fact_flow"):
        hw60 = (hw.groupBy("capture_id", "src_ip", F.date_trunc("minute", "window_start").alias("minute_ts"))
                  .agg(F.max("n_dst_ips").alias("src_max_dst_ips_10s"),
                       F.max("n_dst_ports").alias("src_max_dst_ports_10s"),
                       F.max("n_pkts").alias("src_max_pkts_10s"),
                       F.max("n_syn").alias("src_max_syn_10s")))
        f = flows.withColumn("minute_ts", F.date_trunc("minute", "window_start"))
        f = f.join(hw60, ["capture_id", "src_ip", "minute_ts"], "left")
        fact = (f.withColumn("src_host_key", host_key(F.concat_ws("|", "capture_id", "src_ip"), salt))
                 .withColumn("dst_host_key", host_key(F.concat_ws("|", "capture_id", "dst_ip"), salt))
                 .withColumn("time_key", F.date_format("minute_ts", "yyyyMMddHHmm").cast("long"))
                 .withColumn("service_key", F.sha2(F.concat_ws("|", "service_name", "proto_name", "dst_port_class"), 256).substr(1, 16))
                 .join(dim_capture.select("capture_id", "capture_key"), "capture_id")
                 .select("flow_id", "capture_id", "capture_key", "src_host_key", "dst_host_key", "service_key",
                         "time_key", "window_start", "fase", "label", "proto_name", "dst_port_class",
                         "n_pkts", "n_bytes", "duration_s", "pps", "bps", "iat_mean", "len_mean", "len_std",
                         "len_min", "len_max", "payload_mean", "syn_ratio", "ack_ratio", "rst_ratio",
                         "psh_ratio", "n_icmp_types",
                         F.coalesce("src_max_dst_ips_10s", F.lit(0)).alias("src_max_dst_ips_10s"),
                         F.coalesce("src_max_dst_ports_10s", F.lit(0)).alias("src_max_dst_ports_10s"),
                         F.coalesce("src_max_pkts_10s", F.lit(0)).alias("src_max_pkts_10s"),
                         F.coalesce("src_max_syn_10s", F.lit(0)).alias("src_max_syn_10s")))

    with log.stage("write"):
        g = lambda t: path(args, "gold", t)
        dim_capture.coalesce(1).write.mode("overwrite").parquet(g("dim_capture"))
        dim_host.coalesce(1).write.mode("overwrite").parquet(g("dim_host"))
        dim_service.coalesce(1).write.mode("overwrite").parquet(g("dim_service"))
        dim_time.coalesce(1).write.mode("overwrite").parquet(g("dim_time"))
        fact.repartition("capture_id").write.mode("overwrite").partitionBy("capture_id").parquet(g("fact_flow"))

    log.extra.update({t: spark.read.parquet(path(args, "gold", t)).count()
                      for t in ["dim_capture", "dim_host", "dim_service", "dim_time", "fact_flow"]})
    log.save()


if __name__ == "__main__":
    main()
