-- Run as the schema owner. The app logs in as sentinel_app, which owns nothing and cannot bypass RLS.
CREATE ROLE sentinel_app NOLOGIN NOSUPERUSER NOBYPASSRLS;
CREATE TABLE tenants(id text PRIMARY KEY);
CREATE TABLE staff(tenant_id text NOT NULL REFERENCES tenants, username text NOT NULL, role text NOT NULL,
  PRIMARY KEY(tenant_id, username));
CREATE TABLE audit(tenant_id text NOT NULL REFERENCES tenants, id bigserial, actor text NOT NULL,
  action text NOT NULL, PRIMARY KEY(tenant_id, id));
DO $$ DECLARE t text; BEGIN FOREACH t IN ARRAY ARRAY['staff','audit'] LOOP
  EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
  EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
  EXECUTE format('CREATE POLICY tenant ON %I USING (tenant_id = current_setting(''app.tenant_id'', true))', t);
END LOOP; END $$;
GRANT SELECT, INSERT, UPDATE ON staff TO sentinel_app;
GRANT SELECT, INSERT ON audit TO sentinel_app;
GRANT USAGE ON SEQUENCE audit_id_seq TO sentinel_app;

