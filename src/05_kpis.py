"""Etapa 5 - Capa de consumo: indicadores (KPI) para el tablero del SOC.

Lee gold.fact_alert + dimensiones y escribe gold/kpi_*:
  kpi_resumen          comparación reglas vs modelo en el periodo de prueba
  kpi_alertas_minuto   serie temporal de alertas y falsos positivos
  kpi_cobertura_host   flujos maliciosos detectados por host infectado (periodo de prueba)
  kpi_servicios        flujos maliciosos y alertas por servicio IANA
Se consulta desde Athena (AWS) o directamente en Parquet (local).
"""
from pyspark.sql import functions as F

from common import RunLog, parse_args, path, spark_session


def main():
    args = parse_args({"--triage_min": {"type": float, "default": 10.0}})
    spark = spark_session("05_kpis")
    log = RunLog(spark, args, "05_kpis")
    g = lambda t: path(args, "gold", t)
    fa = spark.read.parquet(g("fact_alert"))
    ff = spark.read.parquet(g("fact_flow")).select("flow_id", "service_key")
    dh = spark.read.parquet(g("dim_host"))
    ds = spark.read.parquet(g("dim_service"))

    det = (fa.select("*", F.lit("reglas_umbral").alias("detector"), F.col("alerta_regla").alias("alerta"))
             .unionByName(fa.select("*", F.lit("modelo_rf").alias("detector"), F.col("alerta_modelo").alias("alerta"))))

    with log.stage("kpis"):
        test = det.where("split = 'test'")
        resumen = (test.groupBy("detector").agg(
            F.sum("alerta").alias("alertas"),
            F.sum(((F.col("alerta") == 1) & (F.col("label") == 0)).cast("int")).alias("falsos_positivos"),
            F.sum(((F.col("alerta") == 1) & (F.col("label") == 1)).cast("int")).alias("verdaderos_positivos"),
            F.sum((F.col("label") == 1).cast("int")).alias("flujos_maliciosos"),
            F.count("*").alias("flujos_evaluados"))
            .withColumn("pct_alertas_falsas", F.round(100 * F.col("falsos_positivos") / F.greatest(F.col("alertas"), F.lit(1)), 2))
            .withColumn("tasa_deteccion_pct", F.round(100 * F.col("verdaderos_positivos") / F.col("flujos_maliciosos"), 2))
            .withColumn("horas_triage_falsos", F.round(F.col("falsos_positivos") * args.triage_min / 60, 1)))
        resumen.coalesce(1).write.mode("overwrite").parquet(g("kpi_resumen"))

        # misma comparación agrupando alertas por host y minuto (como las consolida un SIEM)
        hm = (test.where("alerta = 1").groupBy("detector", "src_host_key", "time_key")
                  .agg(F.max("label").alias("es_botnet"))
                  .groupBy("detector").agg(F.count("*").alias("alertas_host_minuto"),
                                           F.sum((F.col("es_botnet") == 0).cast("int")).alias("falsas_host_minuto"))
                  .withColumn("pct_falsas_host_minuto",
                              F.round(100 * F.col("falsas_host_minuto") / F.col("alertas_host_minuto"), 2)))
        hm.coalesce(1).write.mode("overwrite").parquet(g("kpi_resumen_host_minuto"))

        serie = (det.groupBy("capture_id", "time_key", "window_start", "detector").agg(
            F.sum("alerta").alias("alertas"),
            F.sum(((F.col("alerta") == 1) & (F.col("label") == 0)).cast("int")).alias("falsos_positivos"),
            F.sum((F.col("label") == 1).cast("int")).alias("flujos_maliciosos"),
            F.count("*").alias("flujos")))
        serie.coalesce(1).write.mode("overwrite").parquet(g("kpi_alertas_minuto"))

        inf = dh.where("rol = 'infectado'").select(F.col("host_key").alias("src_host_key"), "host_name", "capture_id")
        cobertura = (test.join(inf, ["src_host_key", "capture_id"])
                     .groupBy("host_name", "detector").agg(
                         F.sum((F.col("label") == 1).cast("int")).alias("flujos_maliciosos"),
                         F.sum(((F.col("alerta") == 1) & (F.col("label") == 1)).cast("int")).alias("detectados"))
                     .withColumn("cobertura_pct", F.round(100 * F.col("detectados") / F.greatest(F.col("flujos_maliciosos"), F.lit(1)), 1))
                     .withColumn("host_detectado", F.col("detectados") > 0))
        cobertura.coalesce(1).write.mode("overwrite").parquet(g("kpi_cobertura_host"))

        serv = (det.where("detector = 'modelo_rf'").join(ff, "flow_id").join(ds.select("service_key", "service_name"), "service_key")
                   .groupBy("service_name", "proto_name").agg(
                       F.count("*").alias("flujos"),
                       F.sum((F.col("label") == 1).cast("int")).alias("flujos_maliciosos"),
                       F.sum("alerta").alias("alertas_modelo"))
                   .orderBy(F.desc("flujos_maliciosos")))
        serv.coalesce(1).write.mode("overwrite").parquet(g("kpi_servicios"))

    resumen.show(truncate=False)
    hm.show(truncate=False)
    cobertura.orderBy("host_name", "detector").show(truncate=False)
    log.extra["resumen"] = [r.asDict() for r in resumen.collect()]
    log.extra["resumen_host_minuto"] = [r.asDict() for r in hm.collect()]
    log.extra["cobertura_host"] = [r.asDict() for r in cobertura.collect()]
    log.save()


if __name__ == "__main__":
    main()
