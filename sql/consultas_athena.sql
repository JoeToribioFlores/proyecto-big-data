-- Workgroup: canvia-soc-wg   |   Base de datos: canvia_soc_db
-- Las tablas las crea el crawler al final del workflow.

-- 1. Indicadores principales (periodo de prueba)
SELECT detector, alertas, falsos_positivos, verdaderos_positivos,
       pct_alertas_falsas, tasa_deteccion_pct, horas_triage_falsos
FROM kpi_resumen
ORDER BY detector;

-- 2. Alertas falsas por minuto: ¿en qué momentos las reglas saturan al analista?
SELECT window_start, detector, alertas, falsos_positivos
FROM kpi_alertas_minuto
WHERE capture_id = 'ctu_normal_12'
ORDER BY window_start, detector;

-- 3. Consulta sobre el esquema estrella: flujos y alertas por rol del host origen y servicio
SELECT h.rol, s.service_name, COUNT(*) AS flujos,
       SUM(a.alerta_modelo) AS alertas_modelo, SUM(a.alerta_regla) AS alertas_reglas
FROM fact_flow f
JOIN fact_alert a  ON a.flow_id = f.flow_id
JOIN dim_host h    ON h.host_key = f.src_host_key
JOIN dim_service s ON s.service_key = f.service_key
GROUP BY h.rol, s.service_name
ORDER BY flujos DESC
LIMIT 20;

-- 4. Auditoría (linaje): de una alerta del tablero a su flujo y su captura de origen
SELECT a.flow_id, a.score_modelo, a.alerta_modelo, a.label, f.n_pkts, f.n_bytes,
       f.window_start, c.source_file, c.source_sha256
FROM fact_alert a
JOIN fact_flow f   ON f.flow_id = a.flow_id
JOIN dim_capture c ON c.capture_key = f.capture_key
WHERE a.alerta_modelo = 1
ORDER BY a.score_modelo DESC
LIMIT 10;

-- 5. Poda de particiones: compare "Data scanned" con y sin el filtro por capture_id
SELECT proto_name, COUNT(*) FROM flows WHERE capture_id = 'ctu_botnet_52' GROUP BY proto_name;
