output "bucket" {
  value = aws_s3_bucket.lake.id
}

output "data_root" {
  value = local.data_root
}

output "workflow" {
  value = aws_glue_workflow.pipeline.name
}

output "glue_database" {
  value = aws_glue_catalog_database.soc.name
}

output "athena_workgroup" {
  value = aws_athena_workgroup.soc.name
}

output "comando_subida_raw" {
  value = "aws s3 sync ./lake/raw ${local.data_root}/raw"
}
