#!/data/data/com.termux/files/usr/bin/bash
export HOME="${HOME:-/data/data/com.termux/files/home}"
unset STAYTURGID_PEERS_JSON PYTHONINSPECT PYTHONPATH
exec python3 "$HOME/.stayturgid/bin/stayturgid_peer_help.py" "$@"
