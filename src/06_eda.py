"""Análisis exploratorio sobre datos LIMPIOS (silver/gold). Genera figuras en docs/figuras.

Corre en local con pandas (las tablas silver/gold ya son pequeñas).
Para leer desde S3: pip install s3fs y --data_root s3://<bucket>/lake
Cada figura responde una pregunta (ver títulos).
"""
import argparse
import json
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import pandas as pd  # noqa: E402

COL = {0: "#2f6f9f", 1: "#c8553d"}
NOMBRE = {0: "Normal", 1: "Botnet"}
FASES_BOT = [("pre_infeccion", "13:46", "13:48:28"), ("infeccion", "13:48:28", "13:49:20"),
             ("post_infeccion", "13:49:20", "13:52:39"), ("ataque_icmp", "13:52:39", "13:54:44")]


def read(root, rel):
    return pd.read_parquet(f"{root}/{rel}")


def style(ax, title, xl=None, yl=None):
    ax.set_title(title, fontsize=11, loc="left")
    if xl:
        ax.set_xlabel(xl)
    if yl:
        ax.set_ylabel(yl)
    ax.spines[["top", "right"]].set_visible(False)
    ax.grid(axis="y", alpha=.3)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data_root", default="./lake")
    ap.add_argument("--out", default="./docs/figuras")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    r = a.data_root.rstrip("/")
    fl = read(r, "silver/flows")
    hw = read(r, "silver/host_windows")
    fa = read(r, "gold/fact_alert")
    fl["label"] = fl["label"].astype(int)
    stats = {}

    # F1 ¿Cuándo aparece el ataque y cómo cambia el volumen?
    fig, axs = plt.subplots(2, 1, figsize=(9, 5.5))
    for ax, cid, tit in [(axs[0], "ctu_normal_12", "Captura normal (CTU-Normal-12)"),
                         (axs[1], "ctu_botnet_52", "Captura botnet Rbot (CTU-52)")]:
        s = hw[hw.capture_id == cid].groupby("window_start").n_pkts.sum()
        ax.plot(s.index, s.values / 10, color=COL[0 if "normal" in cid else 1], lw=1.2)
        style(ax, tit, yl="paquetes / s")
        if "botnet" in cid:
            day = s.index.min().strftime("%Y-%m-%d")
            for i, (f, t0, t1) in enumerate(FASES_BOT):
                ax.axvspan(pd.Timestamp(f"{day} {t0}"), pd.Timestamp(f"{day} {t1}"),
                           color=["#dddddd", "#f4d35e", "#f7a072", "#c8553d"][i], alpha=.25, label=f)
            ax.legend(fontsize=7, ncol=4, loc="upper left")
            ax.set_yscale("log")
    fig.suptitle("F1. ¿Cuándo aparece el ataque y cómo cambia el volumen de tráfico?", fontsize=12, x=0.01, ha="left")
    fig.tight_layout()
    fig.savefig(f"{a.out}/f1_serie_temporal.png", dpi=150)
    stats["pps_max_normal"] = float(hw[hw.capture_id == "ctu_normal_12"].n_pkts.max() / 10)
    stats["pps_max_botnet"] = float(hw[hw.capture_id == "ctu_botnet_52"].n_pkts.max() / 10)

    # F2 ¿Qué protocolos usa cada clase?
    t = fl.groupby(["label", "proto_name"]).agg(flujos=("flow_id", "count"), paquetes=("n_pkts", "sum")).reset_index()
    fig, axs = plt.subplots(1, 2, figsize=(9, 3.6))
    for ax, m in zip(axs, ["flujos", "paquetes"]):
        p = t.pivot(index="proto_name", columns="label", values=m).fillna(0)
        p = 100 * p / p.sum()
        p.columns = [NOMBRE[c] for c in p.columns]
        p.plot.bar(ax=ax, color=[COL[0], COL[1]], rot=0)
        style(ax, f"% de {m} por protocolo", yl="%")
    fig.suptitle("F2. ¿Qué protocolos usa el tráfico normal y el de la botnet?", fontsize=12, x=0.01, ha="left")
    fig.tight_layout()
    fig.savefig(f"{a.out}/f2_protocolos.png", dpi=150)
    stats["protocolos"] = t.to_dict(orient="records")

    # F3 ¿Por qué las reglas de umbral confunden el P2P legítimo con un ataque?
    hw["label"] = hw["label"].fillna(-1).astype(int)
    fig, ax = plt.subplots(figsize=(8, 4))
    for lab, mk in ((0, "o"), (1, "^")):
        v = hw[hw.label == lab]
        ax.scatter(v.n_dst_ips.clip(lower=0.8), (v.n_pkts / 10).clip(lower=0.08), s=10, alpha=.45,
                   color=COL[lab], marker=mk, label=f"{NOMBRE[lab]} ({len(v)} ventanas de 10 s)")
    ax.axvline(20, color="k", ls="--", lw=1)
    ax.axhline(100, color="k", ls=":", lw=1)
    ax.text(21, 5000, "regla: > 20 destinos", fontsize=8)
    ax.text(0.9, 130, "regla: > 1000 paquetes / 10 s", fontsize=8)
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.legend(fontsize=8, loc="center right")
    style(ax, "F3. ¿Por qué las reglas de umbral confunden el P2P legítimo con un ataque?",
          "IPs destino distintas por host (10 s)", "paquetes / s del host")
    fig.tight_layout()
    fig.savefig(f"{a.out}/f3_reglas_umbral.png", dpi=150)
    nv = hw[hw.label == 0]
    stats["ventanas_normales_que_disparan_regla_pct"] = round(
        100 * ((nv.n_dst_ips > 20) | (nv.n_pkts > 1000) | (nv.n_dst_ports > 20)).mean(), 2)
    te0 = fa[(fa.split == "test") & (fa.label == 0) & (fa.alerta_regla == 1)]
    stats["falsos_positivos_reglas_por_regla"] = {c: int(te0[c].sum()) for c in
                                                  ["regla_escaneo_puertos", "regla_inundacion", "regla_abanico_destinos", "regla_syn"]}

    # F4 ¿Qué distingue a un flujo de la botnet?
    fig, axs = plt.subplots(1, 3, figsize=(10, 3.6))
    for ax, c, tit in [(axs[0], "len_mean", "tamaño medio de trama (B)"),
                       (axs[1], "pps", "paquetes por segundo"),
                       (axs[2], "duration_s", "duración del flujo (s)")]:
        data = [fl[fl.label == 0][c].clip(lower=1e-3), fl[fl.label == 1][c].clip(lower=1e-3)]
        ax.boxplot(data, showfliers=False, patch_artist=True, boxprops=dict(facecolor="#eeeeee"))
        ax.set_xticks([1, 2], ["Normal", "Botnet"])
        ax.set_yscale("log")
        style(ax, tit)
    fig.suptitle("F4. ¿Qué rasgos del flujo separan normal de botnet?", fontsize=12, x=0.01, ha="left")
    fig.tight_layout()
    fig.savefig(f"{a.out}/f4_rasgos_flujo.png", dpi=150)
    stats["mediana_por_clase"] = fl.groupby("label")[["len_mean", "pps", "duration_s", "n_pkts", "payload_mean"]].median().round(3).to_dict()

    # F5 ¿Cuántas alertas falsas genera cada detector en el periodo de prueba?
    te = fa[fa.split == "test"]
    rows = []
    for det, col in [("Reglas de umbral", "alerta_regla"), ("Modelo Random Forest", "alerta_modelo")]:
        rows.append({"detector": det,
                     "Alertas verdaderas": int(((te[col] == 1) & (te.label == 1)).sum()),
                     "Alertas falsas": int(((te[col] == 1) & (te.label == 0)).sum())})
    d = pd.DataFrame(rows).set_index("detector")
    fig, ax = plt.subplots(figsize=(8, 3.2))
    d.plot.barh(stacked=True, ax=ax, color=["#2a9d8f", "#c8553d"])
    for i, (tv, fv) in enumerate(d.values):
        ax.text(tv + fv + 10, i, f"{tv + fv} alertas, {100 * fv / max(tv + fv, 1):.1f} % falsas", va="center", fontsize=9)
    style(ax, "F5. ¿Cuántas alertas tendría que revisar el analista? (periodo de prueba)", "alertas")
    ax.set_ylabel("")
    ax.set_xlim(0, d.values.sum(axis=1).max() * 1.45)
    fig.tight_layout()
    fig.savefig(f"{a.out}/f5_alertas_reglas_vs_modelo.png", dpi=150)

    # F6 importancias de variables (si existen las métricas)
    mpath = f"{r}/models/metrics"
    try:
        txt = "".join(open(os.path.join(mpath, f)).read() for f in os.listdir(mpath) if f.startswith("part-"))
        m = json.loads(txt)
        imp = pd.DataFrame(m.get("importancias_top10", []), columns=["variable", "importancia"]).iloc[::-1]
        fig, ax = plt.subplots(figsize=(8, 3.8))
        ax.barh(imp.variable, imp.importancia, color=COL[0])
        style(ax, "F6. ¿En qué variables se apoya el modelo definitivo?", "importancia (Random Forest)")
        fig.tight_layout()
        fig.savefig(f"{a.out}/f6_importancias.png", dpi=150)
        stats["metricas_modelos"] = m
    except (FileNotFoundError, ValueError):
        pass

    # F7 vista estática del tablero (los mismos KPI que dashboard/app.py)
    try:
        res = read(r, "gold/kpi_resumen").set_index("detector")
        cob = read(r, "gold/kpi_cobertura_host")
        serie = read(r, "gold/kpi_alertas_minuto")
        fig = plt.figure(figsize=(11, 6.2))
        gs = fig.add_gridspec(2, 4, height_ratios=[1, 2.2])
        cards = [("% alertas falsas", "pct_alertas_falsas", "{:.1f} %"), ("Alertas a revisar", "alertas", "{:.0f}"),
                 ("Tasa de detección", "tasa_deteccion_pct", "{:.1f} %"), ("Horas triage en FP", "horas_triage_falsos", "{:.1f} h")]
        for i, (t_, c_, f_) in enumerate(cards):
            ax = fig.add_subplot(gs[0, i])
            ax.axis("off")
            ax.text(0.02, 0.85, t_, fontsize=10, color="#555")
            ax.text(0.02, 0.38, "Modelo: " + f_.format(res.loc["modelo_rf", c_]), fontsize=13, weight="bold", color="#2a9d8f")
            ax.text(0.02, 0.05, "Reglas: " + f_.format(res.loc["reglas_umbral", c_]), fontsize=10, color="#c8553d")
        ax = fig.add_subplot(gs[1, :3])
        tmin = fa[(fa.split == "test") & (fa.capture_id == "ctu_normal_12")].window_start.min()
        sn = serie[(serie.capture_id == "ctu_normal_12") & (serie.window_start >= tmin)]
        pv2 = sn.pivot_table(index="window_start", columns="detector", values="falsos_positivos", aggfunc="sum").fillna(0)
        pv2.index = pv2.index.strftime("%H:%M")
        pv2[["reglas_umbral", "modelo_rf"]].plot.bar(ax=ax, color=["#c8553d", "#2a9d8f"], rot=0, width=.8)
        ax.legend(["reglas de umbral", "modelo RF"], fontsize=8)
        style(ax, "Alertas falsas por minuto - captura normal, periodo de prueba", "minuto (UTC)", "alertas falsas")
        ax = fig.add_subplot(gs[1, 3])
        pv = cob.pivot(index="host_name", columns="detector", values="cobertura_pct")
        pv[["modelo_rf", "reglas_umbral"]].plot.barh(ax=ax, color=["#2a9d8f", "#c8553d"], legend=False)
        style(ax, "Cobertura por host (%)")
        ax.set_ylabel("")
        fig.suptitle("F7. Vista del tablero del SOC (periodo de prueba)", fontsize=12, x=0.01, ha="left")
        fig.tight_layout()
        fig.savefig(f"{a.out}/f7_tablero.png", dpi=150)
    except (FileNotFoundError, OSError, KeyError):
        pass

    # F8 prueba de escalabilidad (resultado de 08_scalability en _metrics/runs)
    import glob
    files = glob.glob(f"{r}/_metrics/runs/*.json")
    runs = pd.concat([pd.read_json(x, lines=True) for x in files]) if files else pd.DataFrame()
    sc = runs[runs.job == "08_scalability"] if not runs.empty else runs
    if not sc.empty:
        res8 = pd.DataFrame(json.loads(sc.sort_values("ts_utc").iloc[-1]["extra"])["resultados"])
        fig, ax = plt.subplots(figsize=(8, 3.8))
        ax.plot(res8.factor, res8.t_silver_s, "o-", color=COL[1], label="tiempo medido (etapa silver)")
        ax.plot(res8.factor, res8.t_silver_s.iloc[0] * res8.factor, "--", color="#888", label="crecimiento lineal ideal")
        for _, q in res8.iterrows():
            ax.annotate(f"{q.t_silver_s:.0f} s\n{q.filas_bronze / 1e6:.1f} M filas", (q.factor, q.t_silver_s),
                        textcoords="offset points", xytext=(6, -22), fontsize=8)
        ax.legend(fontsize=8)
        style(ax, "F8. ¿Cómo crece el tiempo del pipeline con el volumen? (1 máquina, 2 núcleos)",
              "factor de réplica del conjunto real", "segundos")
        fig.tight_layout()
        fig.savefig(f"{a.out}/f8_escalabilidad.png", dpi=150)
        stats["escalabilidad"] = res8.to_dict(orient="records")

    with open(f"{a.out}/eda_stats.json", "w") as f:
        json.dump(stats, f, indent=1, default=str, ensure_ascii=False)
    print(json.dumps({k: v for k, v in stats.items() if k != "metricas_modelos"}, indent=1, default=str, ensure_ascii=False))


if __name__ == "__main__":
    main()
