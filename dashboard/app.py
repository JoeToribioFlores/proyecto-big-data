"""Tablero del SOC (capa de consumo). Lee las tablas gold/kpi_* en Parquet.

Local : streamlit run dashboard/app.py -- --data_root ./lake
AWS   : pip install s3fs ; streamlit run dashboard/app.py -- --data_root s3://<bucket>/lake
"""
import argparse

import altair as alt
import pandas as pd
import streamlit as st

ap = argparse.ArgumentParser()
ap.add_argument("--data_root", default="./lake")
DATA = ap.parse_args().data_root.rstrip("/")

st.set_page_config(page_title="SOC CANVIA - Detección de botnets", layout="wide")


@st.cache_data
def load(t):
    return pd.read_parquet(f"{DATA}/gold/{t}")


res = load("kpi_resumen").set_index("detector")
serie = load("kpi_alertas_minuto")
cob = load("kpi_cobertura_host")
serv = load("kpi_servicios")

st.title("Detección de tráfico botnet - tablero del SOC")
st.caption("Periodo de prueba (30 % final de cada captura). Fuente: gold/kpi_* del data lake.")

r, m = res.loc["reglas_umbral"], res.loc["modelo_rf"]
c1, c2, c3, c4 = st.columns(4)
c1.metric("% de alertas falsas (modelo)", f"{m.pct_alertas_falsas:.1f} %",
          f"{m.pct_alertas_falsas - r.pct_alertas_falsas:.1f} pp vs reglas", delta_color="inverse")
c2.metric("Alertas a revisar (modelo)", int(m.alertas), f"{int(m.alertas - r.alertas)} vs reglas", delta_color="inverse")
c3.metric("Tasa de detección (modelo)", f"{m.tasa_deteccion_pct:.1f} %",
          f"{m.tasa_deteccion_pct - r.tasa_deteccion_pct:.1f} pp vs reglas")
c4.metric("Horas de triage en falsos positivos", f"{m.horas_triage_falsos:.1f} h",
          f"{m.horas_triage_falsos - r.horas_triage_falsos:.1f} h vs reglas", delta_color="inverse")

with st.expander("Definición de los indicadores"):
    st.markdown("""
| Indicador | Fórmula | Frecuencia | Responsable |
|---|---|---|---|
| % de alertas falsas | falsos positivos / alertas emitidas | diaria | Jefatura de Operaciones SOC |
| Alertas a revisar | alertas emitidas en el periodo | por turno | Coordinador de turno N1 |
| Tasa de detección | flujos botnet alertados / flujos botnet | semanal | Analistas N2/N3 |
| Horas de triage en falsos positivos | falsos positivos x minutos de triage / 60 | mensual | Jefatura de Operaciones SOC |
""")

st.subheader("Alertas por minuto")
det = st.radio("Detector", ["modelo_rf", "reglas_umbral"], horizontal=True)
s = serie[serie.detector == det].copy()
s["tipo"] = "verdaderas"
s2 = s.copy()
s["n"] = s.alertas - s.falsos_positivos
s2["n"], s2["tipo"] = s2.falsos_positivos, "falsas"
chart = (alt.Chart(pd.concat([s, s2])).mark_bar()
         .encode(x=alt.X("window_start:T", title="minuto"), y=alt.Y("sum(n):Q", title="alertas"),
                 color=alt.Color("tipo:N", scale=alt.Scale(domain=["verdaderas", "falsas"],
                                                           range=["#2a9d8f", "#c8553d"])),
                 column=alt.Column("capture_id:N", title=None))
         .properties(width=420, height=220))
st.altair_chart(chart)

a, b = st.columns(2)
with a:
    st.subheader("Cobertura por host infectado")
    st.dataframe(cob.pivot(index="host_name", columns="detector", values="cobertura_pct"))
with b:
    st.subheader("Servicios con flujos maliciosos")
    st.dataframe(serv[serv.flujos_maliciosos > 0].head(10), hide_index=True)
