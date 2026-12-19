# post_check.sh — HAProxy backend blueprint post-apply check (command sequence, argv direct)
# One allowlisted command per line; any non-zero exit fails the whole check.
haproxy -c -f /etc/haproxy/haproxy.cfg
