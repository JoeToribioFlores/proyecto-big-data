# Proyecto Big Data – CANVIA

Pipeline de Big Data que procesa capturas de red (PCAP), detecta tráfico de botnet con Spark MLlib y reduce las alertas falsas del SOC de CANVIA. Se despliega en AWS (S3, Glue, Athena) con Terraform.

Curso Big Data y Analítica de Datos – UPAO 2026-20.

## Datos

| Opción | Enlace |
|---|---|
| Muestra para pruebas (incluida en el repo) | `sample_data/` – 20 000 paquetes reales de cada captura |
| Datos completos (`data.zip`: 2 capturas PCAP + CSV de puertos IANA) | ENLACE_DRIVE_PENDIENTE |

## Estructura

```
proyecto-big-data/
├── src/              pipeline (00 ingesta → 01 bronze → 02 silver → 03 gold → 04 modelos → 05 KPI)
├── dashboard/        tablero Streamlit
├── infra/terraform/  infraestructura AWS
├── reference/        hosts y fases documentadas por la CTU
├── sample_data/      datos de muestra
├── sql/              consultas Athena
└── docs/             arquitectura, figuras, resultados y guía completa
```

## Ejecución local

Requisitos: Python 3.10+ y Java 11 o 17 (recomendado Linux o WSL).

```bash
git clone https://github.com/JoeToribioFlores/proyecto-big-data.git
cd proyecto-big-data
pip install -r requirements.txt
```

Prueba con la muestra:

```bash
mkdir -p lake_sample/raw && cp -r sample_data/raw/* lake_sample/raw/
export DATA_ROOT=../lake_sample SPARK_LOCAL_IP=127.0.0.1
cd src
python 01_bronze_packets.py
python 02_silver_flows.py
python 03_gold_model.py --hash_salt "mi-sal"
python 04_preparar_datos.py
python 04a_regresion_logistica.py --folds 2
python 04b_random_forest.py --folds 2
python 04c_gbt.py --folds 2
python 04d_seleccion_modelo.py
python 05_kpis.py
python -m streamlit run ../dashboard/app.py -- --data_root ../lake_sample
```

Datos completos (descargar `data.zip` y descomprimir en la raíz del repo):

```bash
python src/00_ingest_split.py --input data/2013-12-17_capture1.pcap data/botnet-capture-20110818-bot-2.pcap \
       --data_root ./lake --iana_csv data/service-names-port-numbers.csv
export DATA_ROOT=../lake
cd src && python 01_bronze_packets.py && python 02_silver_flows.py && python 03_gold_model.py --hash_salt "mi-sal" && python 04_preparar_datos.py && \
  python 04a_regresion_logistica.py && python 04b_random_forest.py && python 04c_gbt.py && \
  python 04d_seleccion_modelo.py && python 05_kpis.py
```

## Despliegue en AWS

```bash
cd infra/terraform
cp terraform.tfvars.example terraform.tfvars      # completar correo y sal
terraform init && terraform apply
B=$(terraform output -raw bucket)
cd ../..
aws s3 sync sample_data/raw s3://$B/lake/raw      # o ./lake/raw para los datos completos
aws glue start-workflow-run --name canvia-soc-pipeline
```

Consultar en Athena (workgroup `canvia-soc-wg`, base `canvia_soc_db`): `SELECT * FROM kpi_resumen;`

Eliminar todo al terminar:

```bash
cd infra/terraform && terraform destroy
```

## Equipo
- Melgarejo Ramos, Jose Manuel
- Toribio Flores, Joe Alexis Manuel
