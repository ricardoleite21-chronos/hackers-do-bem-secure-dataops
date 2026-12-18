-- Run these independently on the generated SQLite laboratory.
SELECT * FROM v_alerts_by_rule ORDER BY count DESC,rule;
SELECT * FROM v_risks_by_asset ORDER BY maximum_score DESC, asset_name;
SELECT a.alert_id,a.rule,COUNT(e.event_id) AS evidence_count
FROM alerts a JOIN alert_evidence e ON e.alert_id=a.alert_id GROUP BY a.alert_id,a.rule ORDER BY a.alert_id;
SELECT event_type,outcome,COUNT(*) AS events FROM events GROUP BY event_type,outcome ORDER BY event_type,outcome;
