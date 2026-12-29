-- Run with psql as the schema owner against a dedicated database.
-- Example invocation is in DEPLOY-RENDER.md. The runtime role must already exist.
\set ON_ERROR_STOP on
GRANT USAGE ON SCHEMA public TO :"runtime_role";
GRANT SELECT ON public.gb_schema_version, public.gb_credentials,
  public.gb_incidents, public.gb_events, public.gb_proposals, public.gb_audit,
  public.gb_receipts, public.gb_recovery, public.gb_intelligence,
  public.gb_notifications TO :"runtime_role";
GRANT INSERT ON public.gb_incidents, public.gb_events, public.gb_proposals,
  public.gb_audit, public.gb_receipts, public.gb_recovery,
  public.gb_intelligence, public.gb_notifications TO :"runtime_role";
GRANT UPDATE ON public.gb_incidents, public.gb_proposals, public.gb_recovery,
  public.gb_intelligence, public.gb_notifications TO :"runtime_role";
