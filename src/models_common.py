"""Piezas compartidas por los scripts de modelado (04 a 04d).

Todos los modelos usan el mismo conjunto preparado (models/dataset), la misma
preparación de variables y las mismas métricas, para que la comparación sea justa.
"""
import json

from pyspark.ml import Pipeline
from pyspark.ml.evaluation import BinaryClassificationEvaluator
from pyspark.ml.feature import OneHotEncoder, StandardScaler, StringIndexer, VectorAssembler
from pyspark.ml.tuning import CrossValidator
from pyspark.sql import functions as F

from common import path

NUMERIC = ["n_pkts", "n_bytes", "duration_s", "pps", "bps", "iat_mean", "len_mean", "len_std",
           "len_min", "len_max", "payload_mean", "syn_ratio", "ack_ratio", "rst_ratio", "psh_ratio",
           "n_icmp_types", "src_max_dst_ips_10s", "src_max_dst_ports_10s", "src_max_pkts_10s",
           "src_max_syn_10s"]
LOG_COLS = ["n_pkts", "n_bytes", "duration_s", "pps", "bps", "iat_mean", "src_max_dst_ips_10s",
            "src_max_dst_ports_10s", "src_max_pkts_10s", "src_max_syn_10s"]
CATEG = ["proto_name", "dst_port_class"]
FEATS_NUM = [c + "_log" if c in LOG_COLS else c for c in NUMERIC]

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


def evaluate(pred, score_col="rawPrediction"):
    """Métricas en prueba y en el subconjunto sin ICMP (escenario sin ataque volumétrico)."""
    return {"test": metrics(pred, "prediction", score_col),
            "test_sin_icmp": metrics(pred.where("proto_name != 'icmp'"), "prediction", score_col)}


def build_prep():
    idx = [StringIndexer(inputCol=c, outputCol=c + "_idx", handleInvalid="keep") for c in CATEG]
    ohe = OneHotEncoder(inputCols=[c + "_idx" for c in CATEG], outputCols=[c + "_ohe" for c in CATEG])
    asm = VectorAssembler(inputCols=FEATS_NUM + [c + "_ohe" for c in CATEG], outputCol="raw_features")
    scl = StandardScaler(inputCol="raw_features", outputCol="features")
    return [*idx, ohe, asm, scl]


def load_dataset(spark, args):
    df = spark.read.parquet(path(args, "models", "dataset")).orderBy("flow_id").cache()
    return df, df.where("split='train'"), df.where("split='test'")


def write_json(spark, args, name, obj):
    spark.createDataFrame([(json.dumps(obj, ensure_ascii=False),)], "value string") \
        .coalesce(1).write.mode("overwrite").text(path(args, "models", name))


def read_json(spark, args, name):
    return json.loads("".join(r.value for r in spark.read.text(path(args, "models", name)).collect()))


def train_cv(spark, args, log, name, estimator, grid):
    """Validación cruzada sobre entrenamiento, evaluación en prueba y guardado del mejor ajuste."""
    df, train, test = load_dataset(spark, args)
    ev = BinaryClassificationEvaluator(labelCol="label", metricName="areaUnderPR")
    with log.stage("cv_" + name):
        cv = CrossValidator(estimator=Pipeline(stages=build_prep() + [estimator]), estimatorParamMaps=grid,
                            evaluator=ev, numFolds=args.folds, seed=42, parallelism=2)
        cvm = cv.fit(train)
    best = cvm.bestModel
    params = {p.name: v for p, v in best.stages[-1].extractParamMap().items()
              if p.name in ("regParam", "elasticNetParam", "numTrees", "maxDepth", "maxIter")}
    res = {"cv_auc_pr": round(max(cvm.avgMetrics), 4), "best_params": params, **evaluate(best.transform(test))}
    best.write().overwrite().save(path(args, "models", name))
    write_json(spark, args, "metrics_" + name, res)
    log.extra[name] = res
    print(json.dumps({name: res}, indent=1, ensure_ascii=False))
    return res
