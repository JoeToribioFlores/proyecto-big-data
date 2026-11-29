"""Etapa 4d - Selección del modelo definitivo y predicciones.

Elige, entre los modelos entrenados (04a-04c), el de mayor AUC-PR en validación
cruzada (no en prueba), calcula la importancia de variables y escribe
gold.fact_alert con la probabilidad del modelo y las alertas de las reglas.
"""
import json

from pyspark.ml import PipelineModel
from pyspark.ml.functions import vector_to_array
from pyspark.sql import functions as F

from common import RunLog, parse_args, path, spark_session
from models_common import RULES, load_dataset, read_json, write_json

CANDIDATOS = ["lr", "random_forest", "gbt"]


def main():
    args = parse_args()
    spark = spark_session("04d_seleccion_modelo")
    log = RunLog(spark, args, "04d_seleccion_modelo")
    df, train, _test = load_dataset(spark, args)

    results = {"reglas_umbral": read_json(spark, args, "metrics_reglas_umbral"),
               "modelo_base_lr": read_json(spark, args, "metrics_modelo_base_lr")}
    for name in CANDIDATOS:
        try:
            results[name] = read_json(spark, args, "metrics_" + name)
        except Exception:
            print("Modelo no entrenado todavía:", name)
    entrenados = [n for n in CANDIDATOS if n in results]
    best_name = max(entrenados, key=lambda n: results[n]["cv_auc_pr"])
    results["modelo_definitivo"] = best_name
    best = PipelineModel.load(path(args, "models", best_name))

    last = best.stages[-1]
    if hasattr(last, "featureImportances"):
        meta = best.transform(train.limit(5)).schema["raw_features"].metadata["ml_attr"]["attrs"]
        names = [None] * last.featureImportances.size
        for group in meta.values():
            for a in group:
                names[a["idx"]] = a["name"]
        imp = sorted(zip(names, last.featureImportances.toArray().tolist()), key=lambda x: -x[1])[:10]
        results["importancias_top10"] = [(n, round(v, 4)) for n, v in imp]

    with log.stage("predicciones"):
        pred = best.transform(df)
        fact_alert = pred.select(
            "flow_id", "capture_id", "src_host_key", "time_key", "window_start", "split", "fase",
            F.col("label").cast("int").alias("label"), "proto_name",
            F.round(vector_to_array("probability")[1], 4).alias("score_modelo"),
            F.col("prediction").cast("int").alias("alerta_modelo"),
            "alerta_regla", *RULES.keys())
        fact_alert.write.mode("overwrite").partitionBy("capture_id").parquet(path(args, "gold", "fact_alert"))
        best.write().overwrite().save(path(args, "models", "modelo_definitivo"))

    write_json(spark, args, "metrics", results)
    log.extra["results"] = results
    print(json.dumps(results, indent=1, ensure_ascii=False))
    log.save()


if __name__ == "__main__":
    main()
