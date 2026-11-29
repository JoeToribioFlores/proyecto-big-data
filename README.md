# Proyecto Big Data – CANVIA

Pipeline de Big Data que procesa capturas de red (PCAP), detecta tráfico de botnet con Spark MLlib y reduce las alertas falsas del SOC de CANVIA. Se despliega en AWS (S3, Glue y Athena) con Terraform.

Curso Big Data y Analítica de Datos – UPAO 2026-20.

## Datos

Los datos provienen del Stratosphere Lab de la Universidad Técnica Checa (CTU): https://www.stratosphereips.org/

| Captura | Rol en el proyecto | Archivo a descargar |
|---|---|---|
| [CTU-Normal-12](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Normal-12/) | Ruido blanco (tráfico normal) | `2013-12-17_capture1.pcap` (848 MB) |
| [CTU-Malware-Capture-Botnet-52](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-52/) | Ruido malicioso (botnet) | `botnet-capture-20110818-bot-2.pcap` (4.26 GB) |
| [Registro de puertos IANA](https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.csv) | Nombre del servicio de cada puerto | `service-names-port-numbers.csv` |

- Elegimos CTU-Normal-12 porque mezcla tráfico P2P y navegación web cotidiana en lugar de limitarse a un solo protocolo o sitio (como capturas filtradas solo a DNS o a un único portal), ofreciendo un "ruido blanco" más realista y variado para contrastar frente a un ataque sin sesgar el análisis.

- Elegimos CTU-Malware-Capture-Botnet-52 porque aborda directamente el comportamiento de botnets que busca detectar el SOC de CANVIA, evitando capturas hiperespecíficas o de volumen excesivo en el origen, lo que facilita armar el pipeline inicial y luego evaluar su desempeño en la prueba de escalabilidad.

- Descartamos el resto de capturas normales porque muchas están filtradas a un solo protocolo o sitio (como DNS o un único portal), lo que reduce la variedad del tráfico base, y descarté las demás capturas de malware porque varias corresponden a familias o escenarios distintos de botnets, requieren configuraciones o archivos adicionales específicos, o tienen volúmenes mucho mayores que ralentizarían la construcción y prueba inicial del pipeline.

- Si se desea probar el proyecto, no hay necesidad de descargar nada: la carpeta `sample_data/` trae los primeros 20 000 paquetes reales de cada captura y el CSV de IANA.

## 1. Preparar el entorno

Requisitos: Python 3.10 o superior, Java 11 o 17 y Git. Para ejecutar en local se recomienda Linux o WSL, porque Spark en Windows necesita configuración adicional (winutils).

Clonar el repositorio:

```bash
git clone https://github.com/JoeToribioFlores/proyecto-big-data.git
```

```bash
cd proyecto-big-data
```

Instalar las librerías:

```bash
pip install -r requirements.txt
```

Indicar a Spark que use la máquina local (evita errores de red en máquinas virtuales):

```bash
export SPARK_LOCAL_IP=127.0.0.1
```

## 2. Prueba rápida en local con la muestra

Copiar la muestra a una carpeta de trabajo (el "data lake" local):

```bash
mkdir -p lake_sample/raw
```

```bash
cp -r sample_data/raw/* lake_sample/raw/
```

Indicar a los scripts dónde está el data lake y entrar a la carpeta del código:

```bash
export DATA_ROOT=../lake_sample
```

```bash
cd src
```

Convertir los paquetes en tablas (capa bronze):

```bash
python 01_bronze_packets.py
```

Limpiar, unir con IANA y la referencia CTU y armar los flujos (capa silver):

```bash
python 02_silver_flows.py
```

Crear el modelo dimensional y ocultar las IP. La sal es una frase secreta cualquiera:

```bash
python 03_gold_model.py --hash_salt "frase-secreta"
```

Preparar los datos de entrenamiento y las reglas de umbral:

```bash
python 04_preparar_datos.py
```

Entrenar cada modelo (con la muestra se usan 2 particiones de validación):

```bash
python 04a_regresion_logistica.py --folds 2
```

```bash
python 04b_random_forest.py --folds 2
```

```bash
python 04c_gbt.py --folds 2
```

Elegir el mejor modelo y generar las predicciones:

```bash
python 04d_seleccion_modelo.py
```

Calcular los indicadores del tablero:

```bash
python 05_kpis.py
```

Abrir el tablero en el navegador (se detiene con Ctrl + C):

```bash
python -m streamlit run ../dashboard/app.py -- --data_root ../lake_sample
```

## 3. Ejecución en local con los datos completos

Desde la raíz del repositorio, crear la carpeta `data/` y colocar ahí los dos `.pcap` y el CSV de IANA descargados:

```bash
mkdir -p data
```

Trocear las capturas en partes de 32 MB y preparar la zona raw del data lake:

```bash
python src/00_ingest_split.py --input data/2013-12-17_capture1.pcap data/botnet-capture-20110818-bot-2.pcap --data_root ./lake --iana_csv data/service-names-port-numbers.csv
```

Indicar el nuevo data lake:

```bash
export DATA_ROOT=../lake
```

```bash
cd src
```

Ejecutar los mismos scripts de la sección 2, en el mismo orden, sin `--folds 2`:

```bash
python 01_bronze_packets.py
```

```bash
python 02_silver_flows.py
```

```bash
python 03_gold_model.py --hash_salt "frase-secreta"
```

```bash
python 04_preparar_datos.py
```

```bash
python 04a_regresion_logistica.py
```

```bash
python 04b_random_forest.py
```

```bash
python 04c_gbt.py
```

```bash
python 04d_seleccion_modelo.py
```

```bash
python 05_kpis.py
```

## 4. Despliegue en AWS

Requisitos: una cuenta de AWS, [AWS CLI v2](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html) y [Terraform 1.5 o superior](https://developer.hashicorp.com/terraform/install). Estos comandos funcionan en PowerShell y en Linux; donde cambian, se indican las dos formas.

En la consola de AWS, crear un usuario IAM con la política `AdministratorAccess` y una clave de acceso para CLI (no usar la cuenta raíz). Luego conectar la terminal con esa clave (región `us-east-1`, formato `json`):

```bash
aws configure
```

Comprobar la conexión (debe mostrar el número de cuenta y el usuario):

```bash
aws sts get-caller-identity
```

Entrar a la carpeta de infraestructura:

```bash
cd infra/terraform
```

Crear el archivo de variables a partir de la plantilla:

```bash
cp terraform.tfvars.example terraform.tfvars
```

Abrir `terraform.tfvars` y completar:
- `email_alertas_costo`: correo que recibe el aviso si el gasto supera 5 USD.
- `hash_salt`: una frase secreta propia para ocultar las IP.

Descargar los proveedores de Terraform:

```bash
terraform init
```

Revisar qué se va a crear (bucket S3, rol IAM, jobs de Glue, workflow, crawler, Athena y presupuesto):

```bash
terraform plan
```

Crear la infraestructura (escribir `yes` cuando lo pida):

```bash
terraform apply
```

Guardar el nombre del bucket creado en una variable.

PowerShell:

```powershell
$B = terraform output -raw bucket
```

Linux:

```bash
B=$(terraform output -raw bucket)
```

Volver a la raíz del repositorio:

```bash
cd ../..
```

Subir la muestra al data lake en S3 (para los datos completos, ejecutar antes la sección 3 hasta `00_ingest_split.py` y subir `./lake/raw`):

```bash
aws s3 sync sample_data/raw s3://$B/lake/raw
```

Ejecutar el pipeline completo (01 → 02 → 03 → 04 → 04a → 04b → 04c → 04d → 05 → crawler):

```bash
aws glue start-workflow-run --name canvia-soc-pipeline
```

Ver el avance. También se ve en la consola: Glue → Workflows → `canvia-soc-pipeline`. Tarda entre 15 y 20 minutos:

```bash
aws glue get-workflow-runs --name canvia-soc-pipeline --max-results 1 --query "Runs[0].Status"
```

Cuando el estado sea `COMPLETED`, consultar los resultados en la consola de Athena (workgroup `canvia-soc-wg`, base de datos `canvia_soc_db`):

```sql
SELECT * FROM kpi_resumen;
```

Abrir el tablero leyendo directamente desde S3:

```bash
pip install s3fs
```

```bash
python -m streamlit run dashboard/app.py -- --data_root s3://$B/lake
```

## 5. Aplicación web

`terraform apply` también crea una página pública donde cualquier persona sube un `.pcap`, `.pcapng`, `.cap` o `.pcap.gz` (hasta 100 MB) y recibe el análisis: veredicto, hosts y flujos sospechosos con sus IP y puertos, alertas de las reglas, servicios y línea de tiempo. El archivo pasa por las mismas etapas del pipeline (bronze → silver → reglas → modelo Random Forest) en el job de Glue `canvia-soc-09-inferencia`. El modelo ya entrenado con los datos completos va en la carpeta `modelo/`, así que la página funciona sin ejecutar antes el workflow.

Flujo: página (API Gateway + Lambda) → subida directa a S3 `lake/uploads/` → evento S3 → job de Glue 09 → `lake/resultados/<id>/resultado.json` → página. Los archivos subidos y sus resultados se borran solos después de 1 día.

Obtener el enlace (desde `infra/terraform`):

```bash
terraform output -raw app_url
```

Abrir ese enlace en el navegador, arrastrar una captura y esperar. Cada análisis tarda entre 2 y 4 minutos (la mayor parte es el arranque de Glue) y cuesta unos 0,05 USD. La página trae tres capturas de ejemplo para descargar y probar: `ejemplo_botnet.pcap.gz`, `ejemplo_normal.pcapng` y `ejemplo_mixto.pcap`.

Si un análisis falla, revisar el error del job:

```bash
aws glue get-job-runs --job-name canvia-soc-09-inferencia --max-results 1 --query "JobRuns[0].[JobRunState,ErrorMessage]"
```

Probar el mismo análisis en local, sin AWS (después de la sección 2, desde `src` y con `DATA_ROOT=../lake_sample`). El resultado queda en `lake_sample/resultados/prueba/resultado.json`:

```bash
python 09_inferencia.py --upload_key ../app/ejemplos/ejemplo_mixto.pcap --job_id prueba --model_root ../modelo
```

Para apagar todo después de probar se usa la sección 6. Para volver a publicarla antes de una presentación, basta repetir desde `infra/terraform`:

```bash
terraform apply
```

```bash
terraform output -raw app_url
```

El enlace cambia en cada despliegue, por eso hay que copiarlo de nuevo.

## 6. Eliminar todo en AWS

Para no generar costos, al terminar borramos todos los recursos creados:

```bash
cd infra/terraform
```

```bash
terraform destroy
```

## Equipo
- Toribio Flores, Joe Alexis Manuel
- Melgarejo Ramos, Jose Manuel
