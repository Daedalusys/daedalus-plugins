# post_check.sh — PostgreSQL database blueprint post-apply check (command sequence, argv direct)
# One allowlisted command per line; {db_name} is injected from params by the blueprint plugin.
psql -c "SELECT 1 FROM pg_database WHERE datname='{db_name}'"
