# ---------- Aplicación web: subir un .pcap y analizarlo con el pipeline ----------
# Página + API en una Lambda detrás de API Gateway (HTTP API).
# Flujo: página -> URL firmada -> S3 lake/uploads/ -> evento S3 -> Lambda -> job Glue 09_inferencia
#        -> lake/resultados/<id>/resultado.json -> página.

locals {
  app_glue_job = "${var.prefijo}-09-inferencia"
  modelo_dir   = "${path.module}/../../modelo"
  ejemplos_dir = "${path.module}/../../app/ejemplos"
}

# Modelo entrenado con los datos completos, perfil de referencia, ejemplos y registro IANA
resource "aws_s3_object" "modelo" {
  for_each = fileset(local.modelo_dir, "**")
  bucket   = aws_s3_bucket.lake.id
  key      = "lake/app/${each.value}"
  source   = "${local.modelo_dir}/${each.value}"
  etag     = filemd5("${local.modelo_dir}/${each.value}")
}

resource "aws_s3_object" "ejemplos" {
  for_each = fileset(local.ejemplos_dir, "*")
  bucket   = aws_s3_bucket.lake.id
  key      = "lake/app/ejemplos/${each.value}"
  source   = "${local.ejemplos_dir}/${each.value}"
  etag     = filemd5("${local.ejemplos_dir}/${each.value}")
}

resource "aws_s3_object" "iana" {
  bucket = aws_s3_bucket.lake.id
  key    = "lake/raw/reference/iana/service-names-port-numbers.csv"
  source = "${path.module}/../../sample_data/raw/reference/iana/service-names-port-numbers.csv"
  etag   = filemd5("${path.module}/../../sample_data/raw/reference/iana/service-names-port-numbers.csv")
}

# El navegador sube el archivo directo a S3 con una URL firmada
resource "aws_s3_bucket_cors_configuration" "lake" {
  bucket = aws_s3_bucket.lake.id
  cors_rule {
    allowed_methods = ["PUT", "GET"]
    allowed_origins = [aws_apigatewayv2_api.app.api_endpoint]
    allowed_headers = ["*"]
    max_age_seconds = 3000
  }
}

# ---------- Lambda ----------
data "archive_file" "lambda_app" {
  type        = "zip"
  source_dir  = "${path.module}/../../app/lambda"
  output_path = "${path.module}/build/lambda_app.zip"
}

data "aws_iam_policy_document" "lambda_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "lambda_app" {
  name               = "${var.prefijo}-app-lambda-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "lambda_app" {
  statement {
    sid       = "Registros"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.lambda_app.arn}:*"]
  }
  statement {
    sid       = "SubidasYResultados"
    actions   = ["s3:GetObject", "s3:PutObject"]
    resources = ["${aws_s3_bucket.lake.arn}/lake/uploads/*", "${aws_s3_bucket.lake.arn}/lake/resultados/*"]
  }
  statement {
    sid       = "LeerEjemplos"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.lake.arn}/lake/app/ejemplos/*"]
  }
  statement {
    sid       = "ListarBucket"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.lake.arn]
  }
  statement {
    sid       = "LanzarInferencia"
    actions   = ["glue:StartJobRun", "glue:GetJobRun"]
    resources = ["arn:aws:glue:${var.region}:${data.aws_caller_identity.actual.account_id}:job/${local.app_glue_job}"]
  }
}

data "aws_caller_identity" "actual" {}

resource "aws_iam_role_policy" "lambda_app" {
  name   = "app-permisos"
  role   = aws_iam_role.lambda_app.id
  policy = data.aws_iam_policy_document.lambda_app.json
}

resource "aws_cloudwatch_log_group" "lambda_app" {
  name              = "/aws/lambda/${var.prefijo}-app"
  retention_in_days = 7
}

resource "aws_lambda_function" "app" {
  function_name    = "${var.prefijo}-app"
  role             = aws_iam_role.lambda_app.arn
  runtime          = "python3.12"
  handler          = "handler.lambda_handler"
  filename         = data.archive_file.lambda_app.output_path
  source_code_hash = data.archive_file.lambda_app.output_base64sha256
  timeout          = 30
  memory_size      = 256

  environment {
    variables = {
      BUCKET   = aws_s3_bucket.lake.id
      PREFIX   = "lake"
      GLUE_JOB = local.app_glue_job
      MAX_MB   = "100"
    }
  }
  depends_on = [aws_cloudwatch_log_group.lambda_app, aws_iam_role_policy.lambda_app]
}

# ---------- API Gateway (enlace público https) ----------
resource "aws_apigatewayv2_api" "app" {
  name          = "${var.prefijo}-app"
  protocol_type = "HTTP"
  target        = aws_lambda_function.app.arn # crea la ruta $default y el stage automáticamente
}

resource "aws_lambda_permission" "api" {
  statement_id  = "PermitirApiGateway"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.app.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.app.execution_arn}/*/*"
}

# ---------- Evento S3: al llegar un archivo se lanza el análisis ----------
resource "aws_lambda_permission" "s3" {
  statement_id   = "PermitirS3"
  action         = "lambda:InvokeFunction"
  function_name  = aws_lambda_function.app.function_name
  principal      = "s3.amazonaws.com"
  source_arn     = aws_s3_bucket.lake.arn
  source_account = data.aws_caller_identity.actual.account_id
}

resource "aws_s3_bucket_notification" "uploads" {
  bucket = aws_s3_bucket.lake.id
  lambda_function {
    lambda_function_arn = aws_lambda_function.app.arn
    events              = ["s3:ObjectCreated:*"]
    filter_prefix       = "lake/uploads/"
  }
  depends_on = [aws_lambda_permission.s3]
}

output "app_url" {
  description = "Enlace público de la aplicación web"
  value       = aws_apigatewayv2_api.app.api_endpoint
}
