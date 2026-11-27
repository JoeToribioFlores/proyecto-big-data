terraform {
  required_version = ">= 1.5"
  required_providers {
    aws     = { source = "hashicorp/aws", version = "~> 5.60" }
    archive = { source = "hashicorp/archive", version = "~> 2.4" }
    random  = { source = "hashicorp/random", version = "~> 3.6" }
  }
}

provider "aws" {
  region = var.region
  default_tags {
    tags = {
      Proyecto = "canvia-soc-botnet-bigdata"
      Curso    = "BigData-UPAO-2026-20"
      Entorno  = var.entorno
    }
  }
}
