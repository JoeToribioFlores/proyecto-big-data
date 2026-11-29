"""Etapa 9 - Inferencia para la aplicación web: un archivo .pcap/.pcapng subido
pasa por el mismo pipeline (bronze -> silver -> variables -> modelo) y se genera
un informe en JSON que la página muestra.

Entradas:
  --upload_key  ruta del archivo subido (s3://.../lake/uploads/<id>/archivo.pcap o ruta local)
  --job_id      identificador del análisis
Salidas (se borran solas a las 24 h en AWS):
  <data_root>/inferencia/<id>/bronze   paquetes del archivo
  <data_root>/inferencia/<id>/silver   flujos con su predicción
  <data_root>/resultados/<id>/resultado.json
"""
import json
import time
import traceback
from datetime import datetime, timezone

from pyspark.ml import PipelineModel
from pyspark.ml.functions import vector_to_array
from pyspark.sql import functions as F
from pyspark.sql import types as T

import features
from common import parse_args, path, spark_session
from models_common import FEATS_NUM, LOG_COLS, RULES
from pcap_parser import BRONZE_FIELDS, iter_records, parse_packet

MAX_FILAS_TABLA = 25
SCHEMA = T.StructType(
    [T.StructField("pkt_index", T.IntegerType()), T.StructField("ts", T.DoubleType()),
     T.StructField("frame_len", T.IntegerType()), T.StructField("cap_len", T.IntegerType()),
     T.StructField("linktype", T.IntegerType())]
    + [T.StructField(c, {"src_ip": T.StringType(), "dst_ip": T.StringType(),
                         "ip_frag": T.BooleanType()}.get(c, T.IntegerType())) for c in BRONZE_FIELDS])

ETIQUETAS = {  # variable: (descripción, unidad)
    "payload_mean": ("carga útil media por paquete", "B"),
    "len_mean": ("tamaño medio de los paquetes", "B"),
    "n_pkts": ("paquetes en el flujo (1 minuto)", ""),
    "pps": ("paquetes por segundo del flujo", "pps"),
    "duration_s": ("duración del flujo", "s"),
    "syn_ratio": ("proporción de paquetes SYN (intentos de conexión)", "%"),
    "rst_ratio": ("proporción de paquetes RST (conexiones rechazadas)", "%"),
    "n_icmp_types": ("tipos ICMP distintos en el flujo", ""),
    "src_max_dst_ips_10s": ("destinos distintos contactados por el host en 10 s", ""),
    "src_max_dst_ports_10s": ("puertos distintos contactados por el host en 10 s", ""),
    "src_max_pkts_10s": ("paquetes enviados por el host en 10 s", ""),
    "src_max_syn_10s": ("intentos de conexión (SYN) del host en 10 s", ""),
}


# ---------------------------------------------------------------- utilidades
def write_text(dest, text):
    if dest.startswith("s3://"):
        import boto3
        bucket, key = dest[5:].split("/", 1)
        boto3.client("s3").put_object(Bucket=bucket, Key=key, Body=text.encode("utf-8"),
                                      ContentType="application/json")
    else:
        import os
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, "w", encoding="utf-8") as f:
            f.write(text)


def read_text(spark, src):
    return "\n".join(r.value for r in spark.read.text(src, wholetext=True).collect())


def fmt(v, unidad=""):
    if v is None:
        return "-"
    if unidad == "%":
        return f"{100 * v:.0f} %"
    if abs(v) >= 1000:
        s = f"{v:,.0f}".replace(",", " ")
    elif abs(v) >= 10 or float(v).is_integer():
        s = f"{v:.0f}"
    else:
        s = f"{v:.2f}"
    return f"{s} {unidad}".strip()


def motivos(row, perfil, claves=False):
    """Variables en las que el flujo se aleja del tráfico normal y se acerca a la botnet de entrenamiento."""
    out = []
    for var, (desc, unidad) in ETIQUETAS.items():
        v = row.get(var)
        p = perfil["variables"].get(var)
        if v is None or p is None:
            continue
        n, b = p["normal"], p["botnet"]
        fuera = v < n["p05"] or v > n["p95"]
        hacia_botnet = abs(v - b["p50"]) < abs(v - n["p50"])
        if fuera and hacia_botnet:
            iqr = max(n["p75"] - n["p25"], 1e-6)
            out.append((abs(v - n["p50"]) / iqr, var,
                        f"{desc.capitalize()}: {fmt(v, unidad)}. En el tráfico normal suele estar entre "
                        f"{fmt(n['p05'], unidad)} y {fmt(n['p95'], unidad)}; en la botnet de entrenamiento, "
                        f"alrededor de {fmt(b['p50'], unidad)}."))
    out.sort(key=lambda x: -x[0])
    if claves:
        return [k for _, k, _ in out[:3]]
    textos = [t for _, _, t in out[:3]]
    if not textos:
        textos = ["Ninguna variable es extrema por sí sola, pero la combinación de tamaño de paquete, carga útil "
                  "y comportamiento del host se parece a la de la botnet de entrenamiento."]
    return textos


def fuera_de_rango(row, perfil):
    """Cuenta variables fuera del rango observado en todo el entrenamiento (ambas clases)."""
    c = 0
    for var in ETIQUETAS:
        v, p = row.get(var), perfil["variables"].get(var)
        if v is None or p is None:
            continue
        lo = min(p["normal"]["min"], p["botnet"]["min"])
        hi = max(p["normal"]["max"], p["botnet"]["max"])
        c += int(v < lo or v > hi)
    return c


# ---------------------------------------------------------------- pipeline
def parse_file(it):
    import gzip
    for _path, content in it:
        data = gzip.decompress(content) if content[:2] == b"\x1f\x8b" else content
        for idx, ts, orig, incl, hdr, lt in iter_records(data):
            yield (idx, ts, orig, incl, lt) + parse_packet(hdr, lt)


def analizar(spark, args, etapas):
    t = time.time()
    perfil = json.loads(read_text(spark, args.model_root + "/perfil_referencia.json"))
    modelo = PipelineModel.load(args.model_root + "/modelo_definitivo")
    iana = features.load_iana(spark, path(args, "raw_ref", "iana", "service-names-port-numbers.csv"))
    base = f"{args.data_root}/inferencia/{args.job_id}"

    # 1. bronze: parseo del archivo
    rdd = spark.sparkContext.binaryFiles(args.upload_key, minPartitions=1).mapPartitions(parse_file)
    bronze = spark.createDataFrame(rdd, SCHEMA).withColumn("capture_id", F.lit("carga_" + args.job_id))
    bronze.write.mode("overwrite").parquet(base + "/bronze")
    bronze = spark.read.parquet(base + "/bronze").cache()
    total = bronze.count()
    if total == 0:
        raise ValueError("El archivo no contiene paquetes legibles. Verifique que sea un .pcap o .pcapng válido.")
    etapas.append({"etapa": "Bronze: lectura del archivo y parseo de cabeceras", "filas": total,
                   "segundos": round(time.time() - t, 1)})

    # 2. silver: calidad y limpieza
    t = time.time()
    ipv4 = bronze.where((F.col("eth_type") == 0x0800) & F.col("src_ip").isNotNull() & F.col("dst_ip").isNotNull()
                        & (F.col("frame_len") >= 20) & (F.col("ip_len").isNull() | (F.col("ip_len") <= F.col("frame_len"))))
    n_ipv4 = ipv4.count()
    good = ipv4.dropDuplicates(["capture_id", "ts", "src_ip", "dst_ip", "ip_proto", "ip_id", "src_port",
                                "dst_port", "frame_len", "tcp_flags", "icmp_type", "icmp_code"])
    good = features.add_packet_columns(good).cache()
    n_good = good.count()
    if n_good == 0:
        raise ValueError("El archivo no tiene tráfico IPv4 analizable (por ejemplo, solo IPv6, ARP o Wi-Fi sin cabeceras IP).")
    etapas.append({"etapa": "Silver: reglas de calidad (IPv4 válido) y eliminación de duplicados",
                   "filas": n_good, "segundos": round(time.time() - t, 1)})

    # 3. flujos y comportamiento por host (mismo contrato que el entrenamiento)
    t = time.time()
    flows = features.build_flows(good, iana)
    hw = features.build_host_windows(good)
    df = features.add_host_context(flows, hw)
    for c in LOG_COLS:
        df = df.withColumn(c + "_log", F.log1p(F.col(c).cast("double")))
    df = df.fillna(0, subset=FEATS_NUM)
    rule_any = None
    for name, (col, thr) in RULES.items():
        cond = F.col(col) > thr
        df = df.withColumn(name, cond.cast("int"))
        rule_any = cond if rule_any is None else (rule_any | cond)
    df = df.withColumn("alerta_regla", rule_any.cast("int"))
    etapas_flujos = time.time() - t

    # 4. modelo
    t = time.time()
    pred = (modelo.transform(df)
                  .withColumn("score", F.round(vector_to_array("probability")[1], 4))
                  .withColumn("anomalo", F.col("prediction").cast("int"))
                  .drop("raw_features", "features", "rawPrediction", "probability", "proto_name_idx",
                        "dst_port_class_idx", "proto_name_ohe", "dst_port_class_ohe"))
    pred.write.mode("overwrite").parquet(base + "/silver")
    pred = spark.read.parquet(base + "/silver").cache()
    n_flows = pred.count()
    etapas.append({"etapa": "Silver/Gold: flujos de 60 s, servicio IANA y contexto del host", "filas": n_flows,
                   "segundos": round(etapas_flujos, 1)})
    etapas.append({"etapa": "Modelo: Random Forest (mismo modelo del informe)", "filas": n_flows,
                   "segundos": round(time.time() - t, 1)})
    return perfil, bronze, total, n_ipv4, n_good, good, hw, pred


def construir_resultado(perfil, total, n_ipv4, n_good, good, hw, pred):
    g = good.agg(F.min("ts").alias("t0"), F.max("ts").alias("t1"),
                 F.countDistinct("src_ip").alias("hosts")).first()
    a = pred.agg(F.count("*").alias("flujos"), F.sum("anomalo").alias("anom"),
                 F.max("score").alias("max_score"), F.sum("alerta_regla").alias("reglas"),
                 *[F.sum(r).alias(r) for r in RULES]).first()
    n_flows, n_anom = int(a["flujos"]), int(a["anom"] or 0)
    hosts_anom = pred.where("anomalo = 1").select("src_ip").distinct().count()

    # conclusión
    if n_anom == 0:
        nivel, titulo = "limpio", "No se detectó comportamiento de botnet"
        texto = (f"Ninguno de los {n_flows} flujos superó el umbral del modelo (probabilidad 0.5). "
                 f"La probabilidad más alta fue {a['max_score'] or 0:.2f}.")
    else:
        nivel = "anomalo" if (n_anom >= 3 or (a["max_score"] or 0) >= 0.8) else "sospechoso"
        titulo = ("Se detectó comportamiento compatible con una botnet" if nivel == "anomalo"
                  else "Se detectaron algunos flujos sospechosos")
        texto = (f"{n_anom} de {n_flows} flujos ({100 * n_anom / n_flows:.1f} %) se clasificaron como botnet, "
                 f"originados en {hosts_anom} host(s). Revise las tablas de hosts y flujos para ver el motivo de cada alerta.")

    # filas para tablas (pocas: se llevan al driver)
    pred = pred.withColumn("inicio_txt", F.date_format("window_start", "HH:mm"))
    top = (pred.where("anomalo = 1").orderBy(F.desc("score"), F.desc("n_pkts")).limit(MAX_FILAS_TABLA).collect()
           if n_anom else pred.orderBy(F.desc("score")).limit(10).collect())
    flujos = []
    ood_hits = 0
    for r in top:
        d = r.asDict()
        ood_hits += int(fuera_de_rango(d, perfil) >= 2)
        flujos.append({
            "src_ip": d["src_ip"], "src_port": d["src_port"] if d["src_port"] >= 0 else None,
            "dst_ip": d["dst_ip"], "dst_port": d["dst_port"] if d["dst_port"] >= 0 else None,
            "protocolo": d["proto_name"], "servicio": d["service_name"],
            "inicio": d["inicio_txt"],
            "paquetes": int(d["n_pkts"]), "bytes": int(d["n_bytes"]), "pps": round(d["pps"], 2),
            "duracion_s": round(d["duration_s"], 2), "carga_util_media": round(d["payload_mean"], 1),
            "probabilidad": d["score"], "anomalo": bool(d["anomalo"]),
            "reglas": [k.replace("regla_", "").replace("_", " ") for k in RULES if d.get(k)],
            "motivos": motivos(d, perfil) if d["anomalo"] else [],
        })

    muestra = pred.sample(fraction=min(1.0, 2000 / max(n_flows, 1)), seed=1).collect()
    ood = sum(int(fuera_de_rango(r.asDict(), perfil) >= 2) for r in muestra) / max(len(muestra), 1)
    if ood > 0.3:
        conf = ("baja", f"El {100 * ood:.0f} % de los flujos tiene valores fuera de todo lo visto en el entrenamiento. "
                        "La captura es muy distinta a los datos con los que aprendió el modelo: interprete el resultado con cautela.")
    elif ood > 0.1:
        conf = ("media", f"El {100 * ood:.0f} % de los flujos tiene valores poco comunes respecto al entrenamiento.")
    else:
        conf = ("alta", "Los flujos de la captura están dentro de los rangos vistos en el entrenamiento.")

    hosts = (pred.groupBy("src_ip").agg(
                F.count("*").alias("flujos"), F.sum("anomalo").alias("flujos_anomalos"),
                F.sum("n_pkts").alias("paquetes"), F.sum("n_bytes").alias("bytes"),
                F.countDistinct("dst_ip").alias("destinos"), F.countDistinct("dst_port").alias("puertos_destino"),
                F.max("score").alias("probabilidad_max"), F.max("src_max_pkts_10s").alias("max_paquetes_10s"))
             .orderBy(F.desc("flujos_anomalos"), F.desc("probabilidad_max"), F.desc("paquetes"))
             .limit(MAX_FILAS_TABLA).collect())
    protocolos = (pred.groupBy("proto_name").agg(F.count("*").alias("flujos"), F.sum("anomalo").alias("anomalos"),
                                                 F.sum("n_pkts").alias("paquetes"))
                  .orderBy(F.desc("flujos")).collect())
    servicios = (pred.groupBy("service_name", "proto_name").agg(F.count("*").alias("flujos"),
                                                               F.sum("anomalo").alias("anomalos"))
                 .orderBy(F.desc("anomalos"), F.desc("flujos")).limit(15).collect())
    # patrones: variables que más se repiten como motivo entre los flujos anómalos
    patrones = {}
    if n_anom:
        for r in pred.where("anomalo = 1").limit(2000).collect():
            d = r.asDict()
            for k in motivos(d, perfil, claves=True):
                patrones.setdefault(k, []).append(d[k])
    lista_patrones = []
    for k, vals in sorted(patrones.items(), key=lambda x: -len(x[1])):
        desc, unidad = ETIQUETAS[k]
        n = perfil["variables"][k]["normal"]
        vals.sort()
        lista_patrones.append({"patron": desc.capitalize(), "flujos": len(vals),
                               "valor_tipico": fmt(vals[len(vals) // 2], unidad),
                               "rango_normal": f"{fmt(n['p05'], unidad)} a {fmt(n['p95'], unidad)}"})
    tiempo = (pred.groupBy("window_start").agg(F.count("*").alias("flujos"), F.sum("anomalo").alias("anomalos"),
                                               F.sum("n_pkts").alias("paquetes"))
              .withColumn("minuto", F.date_format("window_start", "HH:mm"))
              .orderBy("window_start").limit(720).collect())

    return {
        "veredicto": {"nivel": nivel, "titulo": titulo, "texto": texto},
        "confianza": {"nivel": conf[0], "texto": conf[1]},
        "resumen": {
            "paquetes_leidos": total, "paquetes_ipv4_validos": n_ipv4, "paquetes_descartados": total - n_ipv4,
            "duplicados_eliminados": n_ipv4 - n_good, "paquetes_analizados": n_good,
            "flujos": n_flows, "flujos_anomalos": n_anom,
            "pct_anomalos": round(100 * n_anom / max(n_flows, 1), 2),
            "hosts_origen": int(g["hosts"]), "hosts_sospechosos": hosts_anom,
            "inicio_captura": datetime.fromtimestamp(g["t0"], timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "fin_captura": datetime.fromtimestamp(g["t1"], timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "duracion_captura_s": round(g["t1"] - g["t0"], 1),
            "probabilidad_maxima": a["max_score"],
            "alertas_reglas_umbral": int(a["reglas"] or 0),
            "alertas_por_regla": {k.replace("regla_", "").replace("_", " "): int(a[k] or 0) for k in RULES},
        },
        "hosts": [{k: (round(v, 4) if isinstance(v, float) else v) for k, v in r.asDict().items()} for r in hosts],
        "flujos": flujos,
        "flujos_titulo": ("Flujos clasificados como botnet (los de mayor probabilidad primero)" if n_anom
                          else "No hubo alertas: estos son los 10 flujos con la probabilidad más alta"),
        "protocolos": [r.asDict() for r in protocolos],
        "servicios": [r.asDict() for r in servicios],
        "patrones": lista_patrones,
        "linea_tiempo": [{"minuto": r["minuto"], "flujos": r["flujos"],
                          "anomalos": int(r["anomalos"] or 0), "paquetes": int(r["paquetes"])} for r in tiempo],
        "modelo": {
            "nombre": "Random Forest (150 árboles, profundidad 10)",
            "entrenado_con": "CTU-Normal-12 (tráfico normal) y CTU-Malware-Capture-Botnet-52 (botnet Rbot)",
            "metricas_prueba": "AUC-PR 0.913, precisión 1.00, recall 0.765 en el periodo de prueba",
            "alcance": ("Detecta comportamientos parecidos a los de la botnet de entrenamiento: inundaciones, "
                        "escaneos de puertos y conexiones cortas sin datos hacia servidores de control. "
                        "No está entrenado para otros ataques (exfiltración, ransomware, ataques web)."),
        },
    }


def main():
    args = parse_args({"--upload_key": {"required": True}, "--job_id": {"required": True},
                       "--model_root": {"default": None}, "--file_name": {"default": None}})
    args.model_root = (args.model_root or args.data_root + "/app").rstrip("/")
    spark = spark_session("09_inferencia")
    t0 = time.time()
    etapas = []
    destino = f"{args.data_root}/resultados/{args.job_id}/resultado.json"
    base = {"job_id": args.job_id, "archivo": args.file_name or args.upload_key.rsplit("/", 1)[-1],
            "procesado_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")}
    try:
        perfil, _bronze, total, n_ipv4, n_good, good, hw, pred = analizar(spark, args, etapas)
        res = construir_resultado(perfil, total, n_ipv4, n_good, good, hw, pred)
        res.update(base, estado="completado", etapas=etapas, segundos_totales=round(time.time() - t0, 1))
    except Exception as e:  # el error también se muestra en la página
        traceback.print_exc()
        res = dict(base, estado="error", etapas=etapas,
                   error=str(e) if isinstance(e, ValueError) else
                   "No se pudo procesar el archivo. Verifique que sea una captura .pcap o .pcapng válida.",
                   detalle=type(e).__name__)
    write_text(destino, json.dumps(res, ensure_ascii=False, default=str))
    print(json.dumps({k: res.get(k) for k in ("estado", "veredicto", "resumen", "error")}, indent=1,
                     ensure_ascii=False, default=str))


if __name__ == "__main__":
    main()
