# post_check.sh — Nginx reverse-proxy blueprint post-apply check (command sequence, argv direct)
# One allowlisted command per line; any non-zero exit fails the whole check.
nginx -t
systemctl is-active nginx
