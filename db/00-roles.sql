DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'bench_agent') THEN
    CREATE ROLE bench_agent LOGIN PASSWORD 'bench_agent_local_dev';
  END IF;
END
$$;
