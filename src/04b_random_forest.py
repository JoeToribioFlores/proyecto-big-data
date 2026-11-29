"""Etapa 4b - Random Forest con validación cruzada (numTrees y maxDepth)."""
from pyspark.ml.classification import RandomForestClassifier
from pyspark.ml.tuning import ParamGridBuilder

from common import RunLog, parse_args, spark_session
from models_common import train_cv


def main():
    args = parse_args({"--folds": {"type": int, "default": 3}})
    spark = spark_session("04b_random_forest")
    log = RunLog(spark, args, "04b_random_forest")
    rf = RandomForestClassifier(featuresCol="features", labelCol="label", weightCol="w", seed=42)
    grid = ParamGridBuilder().addGrid(rf.numTrees, [50, 150]).addGrid(rf.maxDepth, [5, 10]).build()
    train_cv(spark, args, log, "random_forest", rf, grid)
    log.save()


if __name__ == "__main__":
    main()
