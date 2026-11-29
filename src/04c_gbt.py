"""Etapa 4c - Gradient Boosted Trees con validación cruzada (maxDepth y maxIter)."""
from pyspark.ml.classification import GBTClassifier
from pyspark.ml.tuning import ParamGridBuilder

from common import RunLog, parse_args, spark_session
from models_common import train_cv


def main():
    args = parse_args({"--folds": {"type": int, "default": 3}})
    spark = spark_session("04c_gbt")
    log = RunLog(spark, args, "04c_gbt")
    gbt = GBTClassifier(featuresCol="features", labelCol="label", weightCol="w", seed=42)
    grid = ParamGridBuilder().addGrid(gbt.maxDepth, [3, 5]).addGrid(gbt.maxIter, [30]).build()
    train_cv(spark, args, log, "gbt", gbt, grid)
    log.save()


if __name__ == "__main__":
    main()
