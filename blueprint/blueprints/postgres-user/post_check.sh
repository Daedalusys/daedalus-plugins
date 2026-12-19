# post_check.sh — PostgreSQL user blueprint post-apply check (command sequence, argv direct)
# One allowlisted command per line; {user} is injected from params by the blueprint plugin.
psql -c "SELECT 1 FROM pg_roles WHERE rolname='{user}'"
