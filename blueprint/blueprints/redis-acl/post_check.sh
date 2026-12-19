# post_check.sh — Redis ACL user blueprint post-apply check (command sequence, argv direct)
# One allowlisted command per line; {user} is injected from params by the blueprint plugin.
redis-cli ACL GETUSER {user}
