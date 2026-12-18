PRAGMA foreign_keys=ON;
CREATE TABLE assets (
 asset_id TEXT PRIMARY KEY, asset_name TEXT NOT NULL, service_model TEXT NOT NULL,
 deployment_model TEXT NOT NULL, classification TEXT NOT NULL CHECK(classification IN ('internal','restricted')),
 impact INTEGER NOT NULL CHECK(impact BETWEEN 1 AND 5),
 public_access INTEGER NOT NULL CHECK(public_access IN (0,1)),
 at_rest_encryption INTEGER NOT NULL CHECK(at_rest_encryption IN (0,1)),
 tls_required INTEGER NOT NULL CHECK(tls_required IN (0,1)),
 least_privilege INTEGER NOT NULL CHECK(least_privilege IN (0,1)),
 audit_logging INTEGER NOT NULL CHECK(audit_logging IN (0,1)),
 mfa_admin INTEGER NOT NULL CHECK(mfa_admin IN (0,1)),
 backup_tested INTEGER NOT NULL CHECK(backup_tested IN (0,1))
);
CREATE TABLE events (
 event_id TEXT PRIMARY KEY, timestamp TEXT NOT NULL, asset_id TEXT NOT NULL REFERENCES assets(asset_id),
 actor TEXT NOT NULL, role TEXT NOT NULL, event_type TEXT NOT NULL, outcome TEXT NOT NULL, zone TEXT NOT NULL
);
CREATE TABLE alerts (
 alert_id TEXT PRIMARY KEY, rule TEXT NOT NULL, severity TEXT NOT NULL CHECK(severity IN ('CRITICAL','HIGH','MEDIUM','LOW')),
 asset_id TEXT NOT NULL REFERENCES assets(asset_id), timestamp TEXT NOT NULL, actor TEXT NOT NULL,
 message TEXT NOT NULL, recommendation TEXT NOT NULL, mode TEXT NOT NULL CHECK(mode='DRY_RUN')
);
CREATE TABLE alert_evidence (
 alert_id TEXT NOT NULL REFERENCES alerts(alert_id), event_id TEXT NOT NULL REFERENCES events(event_id),
 PRIMARY KEY(alert_id,event_id)
);
CREATE TABLE risks (
 risk_id TEXT PRIMARY KEY, asset_id TEXT NOT NULL REFERENCES assets(asset_id), control TEXT NOT NULL,
 field TEXT NOT NULL, title TEXT NOT NULL, likelihood INTEGER NOT NULL CHECK(likelihood BETWEEN 1 AND 5),
 impact INTEGER NOT NULL CHECK(impact BETWEEN 1 AND 5), score INTEGER NOT NULL CHECK(score=likelihood*impact),
 severity TEXT NOT NULL CHECK(severity IN ('CRITICAL','HIGH','MEDIUM','LOW')),
 action TEXT NOT NULL, csf TEXT NOT NULL, status TEXT NOT NULL
);
CREATE INDEX ix_events_time ON events(timestamp);
CREATE INDEX ix_alerts_severity ON alerts(severity);
CREATE INDEX ix_risks_severity ON risks(severity);
CREATE VIEW v_alerts_by_rule AS SELECT rule, COUNT(*) AS count FROM alerts GROUP BY rule;
CREATE VIEW v_risks_by_asset AS SELECT a.asset_name,COUNT(r.risk_id) AS findings,
 COALESCE(MAX(r.score),0) AS maximum_score FROM assets a LEFT JOIN risks r ON r.asset_id=a.asset_id GROUP BY a.asset_id;
