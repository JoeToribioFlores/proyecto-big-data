"""Función Lambda de la aplicación web (una sola URL pública).

  GET  /                       página web (index.html)
  GET  /api/ejemplos           enlaces de descarga de capturas de ejemplo
  POST /api/subir              valida el archivo y entrega una URL firmada para subirlo a S3
  GET  /api/resultado/<id>     estado del análisis o resultado final
  (evento S3)                  al llegar un archivo a lake/uploads/ lanza el job de Glue 09_inferencia
"""
import base64
import json
import os
import re
import time
import uuid
from datetime import datetime, timezone

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

BUCKET = os.environ.get("BUCKET", "")
PREFIX = os.environ.get("PREFIX", "lake")
GLUE_JOB = os.environ.get("GLUE_JOB", "")
MAX_MB = int(os.environ.get("MAX_MB", "100"))
EXTENSIONES = (".pcap", ".pcapng", ".cap", ".pcap.gz")

s3 = boto3.client("s3", config=Config(signature_version="s3v4", s3={"addressing_style": "virtual"}))
glue = boto3.client("glue")
with open(os.path.join(os.path.dirname(__file__), "index.html"), encoding="utf-8") as f:
    PAGINA = f.read()


def respuesta(code, body, tipo="application/json"):
    return {"statusCode": code, "headers": {"Content-Type": tipo, "Cache-Control": "no-store"},
            "body": body if isinstance(body, str) else json.dumps(body, ensure_ascii=False, default=str)}


def leer_json(key):
    try:
        return json.loads(s3.get_object(Bucket=BUCKET, Key=key)["Body"].read())
    except ClientError as e:
        if e.response["Error"]["Code"] in ("NoSuchKey", "404"):
            return None
        raise


def escribir_json(key, obj):
    s3.put_object(Bucket=BUCKET, Key=key, Body=json.dumps(obj, ensure_ascii=False).encode("utf-8"),
                  ContentType="application/json")


def ahora():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def subir(evento):
    try:
        cuerpo = evento.get("body") or "{}"
        if evento.get("isBase64Encoded"):
            cuerpo = base64.b64decode(cuerpo).decode("utf-8")
        datos = json.loads(cuerpo)
    except json.JSONDecodeError:
        return respuesta(400, {"error": "Solicitud inválida."})
    nombre = str(datos.get("nombre", "")).strip()
    tamano = int(datos.get("tamano") or 0)
    if not nombre.lower().endswith(EXTENSIONES):
        return respuesta(400, {"error": "Solo se aceptan capturas de red .pcap, .pcapng, .cap o .pcap.gz."})
    if tamano <= 0 or tamano > MAX_MB * 1024 * 1024:
        return respuesta(400, {"error": f"El archivo debe pesar menos de {MAX_MB} MB."})
    seguro = re.sub(r"[^A-Za-z0-9._-]", "_", nombre)[-80:]
    job_id = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S") + "-" + uuid.uuid4().hex[:8]
    key = f"{PREFIX}/uploads/{job_id}/{seguro}"
    url = s3.generate_presigned_url("put_object", Params={"Bucket": BUCKET, "Key": key}, ExpiresIn=900)
    escribir_json(f"{PREFIX}/resultados/{job_id}/estado.json",
                  {"estado": "esperando_archivo", "archivo": nombre, "creado": ahora(), "t0": time.time()})
    return respuesta(200, {"job_id": job_id, "url": url})


def iniciar_analisis(registro):
    key = registro["s3"]["object"]["key"]
    partes = key.split("/")
    if len(partes) < 4 or partes[-3] != "uploads":
        return
    job_id, archivo = partes[-2], partes[-1]
    estado = leer_json(f"{PREFIX}/resultados/{job_id}/estado.json") or {}
    run = glue.start_job_run(JobName=GLUE_JOB, Arguments={
        "--upload_key": f"s3://{BUCKET}/{key}", "--job_id": job_id, "--file_name": estado.get("archivo", archivo)})
    estado.update(estado="procesando", job_run_id=run["JobRunId"], iniciado=ahora(), t1=time.time())
    escribir_json(f"{PREFIX}/resultados/{job_id}/estado.json", estado)


def resultado(job_id):
    if not re.fullmatch(r"[0-9]{14}-[0-9a-f]{8}", job_id):
        return respuesta(400, {"error": "Identificador inválido."})
    final = leer_json(f"{PREFIX}/resultados/{job_id}/resultado.json")
    if final:
        return respuesta(200, final)
    estado = leer_json(f"{PREFIX}/resultados/{job_id}/estado.json")
    if not estado:
        return respuesta(404, {"estado": "no_encontrado",
                               "error": "No existe ese análisis (los resultados se borran a las 24 horas)."})
    out = {"estado": estado.get("estado"), "archivo": estado.get("archivo"),
           "segundos": round(time.time() - estado.get("t0", time.time()))}
    if estado.get("job_run_id"):
        run = glue.get_job_run(JobName=GLUE_JOB, RunId=estado["job_run_id"])["JobRun"]
        out["glue"] = run["JobRunState"]
        if run["JobRunState"] in ("FAILED", "ERROR", "TIMEOUT", "STOPPED"):
            out.update(estado="error", error="El procesamiento en AWS Glue falló: " +
                       run.get("ErrorMessage", run["JobRunState"])[:300])
    return respuesta(200, out)


def ejemplos():
    out = []
    pref = f"{PREFIX}/app/ejemplos/"
    for o in s3.list_objects_v2(Bucket=BUCKET, Prefix=pref).get("Contents", []):
        nombre = o["Key"][len(pref):]
        if nombre:
            out.append({"nombre": nombre, "mb": round(o["Size"] / 2**20, 1),
                        "url": s3.generate_presigned_url("get_object", Params={"Bucket": BUCKET, "Key": o["Key"]},
                                                         ExpiresIn=3600)})
    return respuesta(200, out)


def lambda_handler(evento, _contexto):
    if "Records" in evento:  # notificación de S3
        for r in evento["Records"]:
            if r.get("eventSource") == "aws:s3":
                iniciar_analisis(r)
        return {"ok": True}
    metodo = evento.get("requestContext", {}).get("http", {}).get("method", "GET")
    ruta = evento.get("rawPath", "/")
    try:
        if metodo == "GET" and ruta in ("/", "/index.html"):
            return respuesta(200, PAGINA, "text/html; charset=utf-8")
        if metodo == "GET" and ruta == "/api/ejemplos":
            return ejemplos()
        if metodo == "POST" and ruta == "/api/subir":
            return subir(evento)
        if metodo == "GET" and ruta.startswith("/api/resultado/"):
            return resultado(ruta.rsplit("/", 1)[-1])
        return respuesta(404, {"error": "Ruta no encontrada."})
    except Exception as e:  # noqa: BLE001
        print("ERROR", repr(e))
        return respuesta(500, {"error": "Error interno de la aplicación."})
