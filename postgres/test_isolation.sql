\set ON_ERROR_STOP on
INSERT INTO tenants VALUES('a'),('b');
INSERT INTO staff VALUES('a','asha','ciso'),('b','ravi','ciso');
SET ROLE sentinel_app;
DO $$ DECLARE n int; BEGIN
  SELECT count(*) INTO n FROM staff; ASSERT n=0, 'no tenant set must show nothing';
  PERFORM set_config('app.tenant_id','a',true);
  SELECT count(*) INTO n FROM staff WHERE tenant_id='b'; ASSERT n=0, 'cross-tenant read';
  UPDATE staff SET role='super_admin' WHERE tenant_id='b'; GET DIAGNOSTICS n=ROW_COUNT; ASSERT n=0, 'cross-tenant update';
  BEGIN INSERT INTO staff VALUES('b','x','ciso'); RAISE 'cross-tenant insert';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN DELETE FROM audit; RAISE 'audit delete allowed';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
\echo TENANT ISOLATION TESTS PASSED

