variable "region" {
  description = "Región AWS (us-east-1 suele ser la más barata para Glue/Athena)"
  type        = string
  default     = "us-east-1"
}

variable "entorno" {
  type    = string
  default = "academico"
}

variable "prefijo" {
  description = "Prefijo de nombres de recursos"
  type        = string
  default     = "canvia-soc"
}

variable "glue_workers" {
  description = "Número de workers G.1X por job (mínimo 2)"
  type        = number
  default     = 2
}

variable "glue_workers_escalabilidad" {
  description = "Workers para la prueba de escalabilidad x10 / x100"
  type        = number
  default     = 10
}

variable "email_alertas_costo" {
  description = "Correo que recibe la alerta de presupuesto"
  type        = string
}

variable "presupuesto_mensual_usd" {
  type    = string
  default = "10"
}

variable "hash_salt" {
  description = "Sal para seudonimizar IPs (se guarda cifrada en SSM, no en el repo)"
  type        = string
  sensitive   = true
}
