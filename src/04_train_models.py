"""Etapa 4 - Modelado sobre gold.fact_flow (Spark MLlib).

  * Línea base de negocio : reglas de umbral típicas de un SOC (sin ML).
  * Modelo base (técnico) : regresión logística sin ajuste.
  * Modelo definitivo     : se elige entre LR, Random Forest y GBT por AUC-PR
                            en validación cruzada (3 folds) sobre entrenamiento.
Partición temporal por captura: el 70 % inicial de cada captura entrena y el
30 % final prueba (no se mezclan ventanas futuras en el entrenamiento).
Columnas excluidas a propósito: IPs, puertos exactos, TTL y tiempos absolutos
(identifican la red o la fecha de captura, no el comportamiento).
"""
import json

from pyspark.ml import Pipeline
from pyspark.ml.classification import GBTClassifier, LogisticRegression, RandomForestClassifier
from pyspark.ml.evaluation import BinaryClassificationEvaluator
from pyspark.ml.feature import OneHotEncoder, StandardScaler, StringIndexer, VectorAssembler
from pyspark.ml.functions import vector_to_array
from pyspark.ml.tuning import CrossValidator, ParamGridBuilder
from pyspark.sql import functions as F

from common import RunLog, parse_args, path, spark_session

NUMERIC = ["n_pkts", "n_bytes", "duration_s", "pps", "bps", "iat_mean", "len_mean", "len_std",
           "len_min", "len_max", "payload_mean", "syn_ratio", "ack_ratio", "rst_ratio", "psh_ratio",
           "n_icmp_types", "src_max_dst_ips_10s", "src_max_dst_ports_10s", "src_max_pkts_10s",
           "src_max_syn_10s"]
LOG_COLS = ["n_pkts", "n_bytes", "duration_s", "pps", "bps", "iat_mean", "src_max_dst_ips_10s",
            "src_max_dst_ports_10s", "src_max_pkts_10s", "src_max_syn_10s"]
CATEG = ["proto_name", "dst_port_class"]

# Reglas de umbral (configuración típica de un SIEM; fijas, no se ajustan con los datos de prueba)
RULES = {  # nombre: (columna, umbral)
    "regla_escaneo_puertos": ("src_max_dst_ports_10s", 20),
    "regla_inundacion": ("src_max_pkts_10s", 1000),
    "regla_abanico_destinos": ("src_max_dst_ips_10s", 20),
    "regla_syn": ("src_max_syn_10s", 20),
}


def metrics(df, pred_col, score_col=None):
    c = df.groupBy().agg(
        F.sum(((F.col(pred_col) == 1) & (F.col("label") == 1)).cast("int")).alias("tp"),
        F.sum(((F.col(pred_col) == 1) & (F.col("label") == 0)).cast("int")).alias("fp"),
        F.sum(((F.col(pred_col) == 0) & (F.col("label") == 0)).cast("int")).alias("tn"),
        F.sum(((F.col(pred_col) == 0) & (F.col("label") == 1)).cast("int")).alias("fn")).first().asDict()
    c = {k: int(v or 0) for k, v in c.items()}
    tp, fp, tn, fn = c["tp"], c["fp"], c["tn"], c["fn"]
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    out = dict(c, precision=round(prec, 4), recall=round(rec, 4),
               f1=round(2 * prec * rec / (prec + rec), 4) if prec + rec else 0.0,
               fpr=round(fp / (fp + tn), 4) if fp + tn else 0.0,
               pct_alertas_falsas=round(fp / (tp + fp), 4) if tp + fp else 0.0,
               alertas=tp + fp)
    if score_col:
        for m in ("areaUnderROC", "areaUnderPR"):
            out[m] = round(BinaryClassificationEvaluator(rawPredictionCol=score_col, labelCol="label",
                                                         metricName=m).evaluate(df), 4)
    return out


def main():
    args = parse_args({"--folds": {"type": int, "default": 3}, "--train_frac": {"type": float, "default": 0.7}})
    spark = spark_session("04_train_models")
    log = RunLog(spark, args, "04_train_models")

    df = spark.read.parquet(path(args, "gold", "fact_flow")).where(F.col("label").isNotNull())
    df = df.withColumn("label", F.col("label").cast("double"))
    for c in LOG_COLS:
        df = df.withColumn(c + "_log", F.log1p(F.col(c).cast("double")))
    feats_num = [c + "_log" if c in LOG_COLS else c for c in NUMERIC]
    df = df.fillna(0, subset=feats_num)

    # partición temporal por captura
    ws = F.col("window_start").cast("double")
    b = df.groupBy("capture_id").agg(F.min(ws).alias("t0"), F.max(ws).alias("t1"))
    df = (df.join(F.broadcast(b), "capture_id")
            .withColumn("split", F.when(ws < F.col("t0") + args.train_frac * (F.col("t1") - F.col("t0")),
                                        "train").otherwise("test")).drop("t0", "t1"))
    # pesos de clase (la clase botnet es minoritaria)
    cnt = {r["label"]: r["count"] for r in df.where("split='train'").groupBy("label").count().collect()}
    w_pos = cnt.get(0.0, 1) / max(cnt.get(1.0, 1), 1)
    df = df.withColumn("w", F.when(F.col("label") == 1, F.lit(w_pos)).otherwise(F.lit(1.0))).cache()
    train, test = df.where("split='train'"), df.where("split='test'")
    log.extra["split_counts"] = {f"{r['split']}_{int(r['label'])}": r["count"]
                                 for r in df.groupBy("split", "label").count().collect()}

    idx = [StringIndexer(inputCol=c, outputCol=c + "_idx", handleInvalid="keep") for c in CATEG]
    ohe = OneHotEncoder(inputCols=[c + "_idx" for c in CATEG], outputCols=[c + "_ohe" for c in CATEG])
    asm = VectorAssembler(inputCols=feats_num + [c + "_ohe" for c in CATEG], outputCol="raw_features")
    scl = StandardScaler(inputCol="raw_features", outputCol="features")
    prep = [*idx, ohe, asm, scl]
    ev = BinaryClassificationEvaluator(labelCol="label", metricName="areaUnderPR")
    results = {}

    # línea base de negocio: reglas
    rule_any = None
    for name, (col, thr) in RULES.items():
        cond = F.col(col) > thr
        df = df.withColumn(name, cond.cast("int"))
        rule_any = cond if rule_any is None else (rule_any | cond)
    df = df.withColumn("alerta_regla", rule_any.cast("int"))
    test = df.where("split='test'")
    results["reglas_umbral"] = {"test": metrics(test, "alerta_regla"),
                                "test_sin_icmp": metrics(test.where("proto_name != 'icmp'"), "alerta_regla")}

    with log.stage("modelo_base_lr"):
        base = Pipeline(stages=prep + [LogisticRegression(featuresCol="features", labelCol="label",
                                                          weightCol="w", maxIter=100)]).fit(train)
        p = base.transform(test)
        results["modelo_base_lr"] = {"test": metrics(p, "prediction", "rawPrediction"),
                                     "test_sin_icmp": metrics(p.where("proto_name != 'icmp'"), "prediction", "rawPrediction")}

    candidates = {
        "lr": (LogisticRegression(featuresCol="features", labelCol="label", weightCol="w", maxIter=100),
               lambda m: ParamGridBuilder().addGrid(m.regParam, [0.0, 0.01, 0.1]).build()),
        "random_forest": (RandomForestClassifier(featuresCol="features", labelCol="label", weightCol="w", seed=42),
                          lambda m: ParamGridBuilder().addGrid(m.numTrees, [50, 150])
                                                      .addGrid(m.maxDepth, [5, 10]).build()),
        "gbt": (GBTClassifier(featuresCol="features", labelCol="label", weightCol="w", seed=42),
                lambda m: ParamGridBuilder().addGrid(m.maxDepth, [3, 5])
                                            .addGrid(m.maxIter, [30]).build()),
    }
    best_name, best_cv, best_model = None, -1, None
    for name, (est, grid) in candidates.items():
        with log.stage("cv_" + name):
            cv = CrossValidator(estimator=Pipeline(stages=prep + [est]), estimatorParamMaps=grid(est),
                                evaluator=ev, numFolds=args.folds, seed=42, parallelism=2)
            cvm = cv.fit(train)
            cv_score = max(cvm.avgMetrics)
            bp = cvm.bestModel.stages[-1]
            params = {p.name: v for p, v in bp.extractParamMap().items()
                      if p.name in ("regParam", "elasticNetParam", "numTrees", "maxDepth", "maxIter")}
            p = cvm.bestModel.transform(test)
            results[name] = {"cv_auc_pr": round(cv_score, 4), "best_params": params,
                             "test": metrics(p, "prediction", "rawPrediction"),
                             "test_sin_icmp": metrics(p.where("proto_name != 'icmp'"), "prediction", "rawPrediction")}
            if cv_score > best_cv:
                best_name, best_cv, best_model = name, cv_score, cvm.bestModel

    results["modelo_definitivo"] = best_name
    last = best_model.stages[-1]
    if hasattr(last, "featureImportances"):
        meta = best_model.transform(train.limit(5)).schema["raw_features"].metadata["ml_attr"]["attrs"]
        names = [None] * last.featureImportances.size
        for group in meta.values():
            for a in group:
                names[a["idx"]] = a["name"]
        imp = sorted(zip(names, last.featureImportances.toArray().tolist()), key=lambda x: -x[1])[:10]
        results["importancias_top10"] = [(n, round(v, 4)) for n, v in imp]

    with log.stage("predicciones"):
        pred = best_model.transform(df)
        fact_alert = pred.select(
            "flow_id", "capture_id", "src_host_key", "time_key", "window_start", "split", "fase",
            F.col("label").cast("int").alias("label"), "proto_name",
            F.round(vector_to_array("probability")[1], 4).alias("score_modelo"),
            F.col("prediction").cast("int").alias("alerta_modelo"),
            "alerta_regla", *RULES.keys())
        fact_alert.write.mode("overwrite").partitionBy("capture_id").parquet(path(args, "gold", "fact_alert"))
        best_model.write().overwrite().save(path(args, "models", "modelo_definitivo"))
        base.write().overwrite().save(path(args, "models", "modelo_base_lr"))

    spark.createDataFrame([(json.dumps(results, ensure_ascii=False),)], "value string") \
        .coalesce(1).write.mode("overwrite").text(path(args, "models", "metrics"))
    log.extra["results"] = results
    print(json.dumps(results, indent=1, ensure_ascii=False))
    log.save()


if __name__ == "__main__":
    main()
