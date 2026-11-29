resource "random_id" "sufijo" {
  byte_length = 3
}

locals {
  bucket    = "${var.prefijo}-lake-${random_id.sufijo.hex}"
  data_root = "s3://${local.bucket}/lake"
}

# Data lake: raw / bronze / silver / gold / models / scale en un solo bucket con prefijos
resource "aws_s3_bucket" "lake" {
  bucket        = local.bucket
  force_destroy = true # facilita 'terraform destroy' al terminar el curso
}

resource "aws_s3_bucket_public_access_block" "lake" {
  bucket                  = aws_s3_bucket.lake.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "lake" {
  bucket = aws_s3_bucket.lake.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "lake" {
  bucket = aws_s3_bucket.lake.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256" # cifrado en reposo SSE-S3 (sin costo adicional)
    }
  }
}

resource "aws_s3_bucket_versioning" "lake" {
  bucket = aws_s3_bucket.lake.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "lake" {
  bucket     = aws_s3_bucket.lake.id
  depends_on = [aws_s3_bucket_versioning.lake]

  rule {
    id     = "replicas-escalabilidad-temporales"
    status = "Enabled"
    filter {
      prefix = "lake/scale/"
    }
    expiration {
      days = 3
    }
  }

  rule {
    id     = "app-subidas-temporales"
    status = "Enabled"
    filter {
      prefix = "lake/uploads/"
    }
    expiration {
      days = 1
    }
  }

  rule {
    id     = "app-resultados-temporales"
    status = "Enabled"
    filter {
      prefix = "lake/resultados/"
    }
    expiration {
      days = 1
    }
  }

  rule {
    id     = "app-inferencia-temporal"
    status = "Enabled"
    filter {
      prefix = "lake/inferencia/"
    }
    expiration {
      days = 1
    }
  }

  rule {
    id     = "raw-a-acceso-infrecuente"
    status = "Enabled"
    filter {
      prefix = "lake/raw/"
    }
    transition {
      days          = 30
      storage_class = "STANDARD_IA"
    }
  }

  rule {
    id     = "limpiar-versiones-antiguas"
    status = "Enabled"
    filter {}
    noncurrent_version_expiration {
      noncurrent_days = 7
    }
  }
}

# Solo se acepta tráfico cifrado (TLS) hacia el bucket
resource "aws_s3_bucket_policy" "solo_tls" {
  bucket     = aws_s3_bucket.lake.id
  depends_on = [aws_s3_bucket_public_access_block.lake]
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenegarSinTLS"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.lake.arn, "${aws_s3_bucket.lake.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
}

# Sal de seudonimización cifrada con la clave administrada de SSM
resource "aws_ssm_parameter" "hash_salt" {
  name  = "/${var.prefijo}/hash_salt"
  type  = "SecureString"
  value = var.hash_salt
}
