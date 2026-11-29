# ---------- Código: scripts y librería compartida ----------
data "archive_file" "libs" {
  type        = "zip"
  source_dir  = "${path.module}/../../src"
  output_path = "${path.module}/build/libs.zip"
  excludes    = ["__pycache__", "__pycache__/*", "06_eda.py"]
}

resource "aws_s3_object" "libs" {
  bucket = aws_s3_bucket.lake.id
  key    = "code/libs.zip"
  source = data.archive_file.libs.output_path
  etag   = data.archive_file.libs.output_md5
}

locals {
  jobs = {
    "01_bronze_packets" = { workers = var.glue_workers, timeout = 30, args = {}, concurrencia = 1 }
    "02_silver_flows"   = { workers = var.glue_workers, timeout = 30, args = {}, concurrencia = 1 }
    "03_gold_model"     = { workers = var.glue_workers, timeout = 20, args = { "--hash_salt_param" = aws_ssm_parameter.hash_salt.name }, concurrencia = 1 }
    "04_preparar_datos"       = { workers = var.glue_workers, timeout = 15, args = {}, concurrencia = 1 }
    "04a_regresion_logistica" = { workers = var.glue_workers, timeout = 30, args = {}, concurrencia = 1 }
    "04b_random_forest"       = { workers = var.glue_workers, timeout = 30, args = {}, concurrencia = 1 }
    "04c_gbt"                 = { workers = var.glue_workers, timeout = 30, args = {}, concurrencia = 1 }
    "04d_seleccion_modelo"    = { workers = var.glue_workers, timeout = 15, args = {}, concurrencia = 1 }
    "05_kpis"           = { workers = var.glue_workers, timeout = 15, args = {}, concurrencia = 1 }
    "07_optimization"   = { workers = var.glue_workers, timeout = 30, args = {}, concurrencia = 1 }
    "08_scalability"    = { workers = var.glue_workers_escalabilidad, timeout = 120, args = { "--factors" = "1,10,100" }, concurrencia = 1 }
    "09_inferencia"     = { workers = var.glue_workers, timeout = 20, args = {}, concurrencia = 3 }
  }
}

resource "aws_s3_object" "scripts" {
  for_each = local.jobs
  bucket   = aws_s3_bucket.lake.id
  key      = "code/src/${each.key}.py"
  source   = "${path.module}/../../src/${each.key}.py"
  etag     = filemd5("${path.module}/../../src/${each.key}.py")
}

resource "aws_cloudwatch_log_group" "glue" {
  name              = "/aws-glue/jobs/${var.prefijo}"
  retention_in_days = 14
}

resource "aws_glue_job" "job" {
  for_each          = local.jobs
  name              = "${var.prefijo}-${replace(each.key, "_", "-")}"
  role_arn          = aws_iam_role.glue.arn
  glue_version      = "5.0"
  worker_type       = "G.1X"
  number_of_workers = each.value.workers
  timeout           = each.value.timeout
  max_retries       = 0

  command {
    name            = "glueetl"
    python_version  = "3"
    script_location = "s3://${aws_s3_bucket.lake.id}/${aws_s3_object.scripts[each.key].key}"
  }

  execution_property {
    max_concurrent_runs = each.value.concurrencia
  }

  default_arguments = merge({
    "--data_root"                        = local.data_root
    "--run_tag"                          = "aws"
    "--engine"                           = "glue"
    "--extra-py-files"                   = "s3://${aws_s3_bucket.lake.id}/${aws_s3_object.libs.key}"
    "--enable-metrics"                   = "true"
    "--enable-continuous-cloudwatch-log" = "true"
    "--continuous-log-logGroup"          = aws_cloudwatch_log_group.glue.name
    "--enable-job-insights"              = "true"
  }, each.value.args)
}

# ---------- Orquestación: workflow 01 -> 02 -> 03 -> 04 -> 04a -> 04b -> 04c -> 04d -> 05 -> crawler ----------
resource "aws_glue_workflow" "pipeline" {
  name        = "${var.prefijo}-pipeline"
  description = "PCAP -> bronze -> silver -> gold -> modelo -> KPIs -> catálogo"
}

resource "aws_glue_trigger" "inicio" {
  name          = "${var.prefijo}-inicio"
  type          = "ON_DEMAND"
  workflow_name = aws_glue_workflow.pipeline.name
  actions {
    job_name = aws_glue_job.job["01_bronze_packets"].name
  }
}

locals {
  cadena = [
    ["01_bronze_packets", "02_silver_flows"],
    ["02_silver_flows", "03_gold_model"],
    ["03_gold_model", "04_preparar_datos"],
    ["04_preparar_datos", "04a_regresion_logistica"],
    ["04a_regresion_logistica", "04b_random_forest"],
    ["04b_random_forest", "04c_gbt"],
    ["04c_gbt", "04d_seleccion_modelo"],
    ["04d_seleccion_modelo", "05_kpis"],
  ]
}

resource "aws_glue_trigger" "paso" {
  count         = length(local.cadena)
  name          = "${var.prefijo}-tras-${replace(local.cadena[count.index][0], "_", "-")}"
  type              = "CONDITIONAL"
  workflow_name     = aws_glue_workflow.pipeline.name
  start_on_creation = true # sin esto el trigger queda en estado CREATED y el workflow se detiene
  predicate {
    conditions {
      job_name = aws_glue_job.job[local.cadena[count.index][0]].name
      state    = "SUCCEEDED"
    }
  }
  actions {
    job_name = aws_glue_job.job[local.cadena[count.index][1]].name
  }
}

resource "aws_glue_trigger" "catalogar" {
  name              = "${var.prefijo}-catalogar"
  type              = "CONDITIONAL"
  workflow_name     = aws_glue_workflow.pipeline.name
  start_on_creation = true
  predicate {
    conditions {
      job_name = aws_glue_job.job["05_kpis"].name
      state    = "SUCCEEDED"
    }
  }
  actions {
    crawler_name = aws_glue_crawler.gold.name
  }
}

# ---------- Catálogo de metadatos ----------
resource "aws_glue_catalog_database" "soc" {
  name        = replace("${var.prefijo}_db", "-", "_")
  description = "Catálogo del data lake SOC (silver y gold)"
}

locals {
  tablas_catalogo = [
    "gold/fact_flow", "gold/fact_alert", "gold/dim_host", "gold/dim_service", "gold/dim_time",
    "gold/dim_capture", "gold/kpi_resumen", "gold/kpi_alertas_minuto", "gold/kpi_cobertura_host",
    "gold/kpi_servicios", "gold/kpi_resumen_host_minuto", "silver/flows", "silver/host_windows",
  ]
}

resource "aws_glue_crawler" "gold" {
  name          = "${var.prefijo}-crawler-gold"
  role          = aws_iam_role.glue.arn
  database_name = aws_glue_catalog_database.soc.name
  table_prefix  = ""

  dynamic "s3_target" {
    for_each = local.tablas_catalogo
    content {
      path = "s3://${aws_s3_bucket.lake.id}/lake/${s3_target.value}/"
    }
  }

  schema_change_policy {
    update_behavior = "UPDATE_IN_DATABASE"
    delete_behavior = "LOG"
  }
}
