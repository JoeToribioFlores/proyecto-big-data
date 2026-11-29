"""Etapa 4a - Regresión logística.

  * Modelo base (línea base técnica de la semana 7): sin ajuste de hiperparámetros.
  * Regresión logística ajustada: regParam elegido por validación cruzada (AUC-PR).
"""
from pyspark.ml import Pipeline
from pyspark.ml.classification import LogisticRegression
from pyspark.ml.tuning import ParamGridBuilder

from common import RunLog, parse_args, path, spark_session
from models_common import build_prep, evaluate, load_dataset, train_cv, write_json


def main():
    args = parse_args({"--folds": {"type": int, "default": 3}})
    spark = spark_session("04a_regresion_logistica")
    log = RunLog(spark, args, "04a_regresion_logistica")

    _df, train, test = load_dataset(spark, args)
    with log.stage("modelo_base_lr"):
        base = Pipeline(stages=build_prep() + [LogisticRegression(featuresCol="features", labelCol="label",
                                                                  weightCol="w", maxIter=100)]).fit(train)
        res_base = evaluate(base.transform(test))
    base.write().overwrite().save(path(args, "models", "modelo_base_lr"))
    write_json(spark, args, "metrics_modelo_base_lr", res_base)
    log.extra["modelo_base_lr"] = res_base

    lr = LogisticRegression(featuresCol="features", labelCol="label", weightCol="w", maxIter=100)
    grid = ParamGridBuilder().addGrid(lr.regParam, [0.0, 0.01, 0.1]).build()
    train_cv(spark, args, log, "lr", lr, grid)
    log.save()


if __name__ == "__main__":
    main()
