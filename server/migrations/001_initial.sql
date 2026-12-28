-- SQLAlchemy Base.metadata is the schema authority (server/db.py).
-- Fresh installation: Database(url) creates schema transactionally, then records v1.
-- Never run destructive reset migrations against an existing database.
CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY);
INSERT OR IGNORE INTO schema_migrations(version) VALUES (1);
