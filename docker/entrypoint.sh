#!/bin/sh
# Checks the mounted folders first: a wrong owner is the usual reason for a container that does not start.
set -eu
umask 027
if [ "${1:-serve}" = serve ]; then
  for d in /data /cases; do
    if ! [ -w "$d" ]; then
      echo "Hayabusa GUI cannot write to $d (it runs as user $(id -u):$(id -g))." >&2
      echo "On the server, create the folders before the first start and give them to that user, or set HG_UID / HG_GID in .env to the owner of the folders (see docs/docker.md)." >&2
      exit 1
    fi
  done
  mkdir -p /tmp/hayabusa-gui
  chmod 700 /tmp/hayabusa-gui
  [ $# -gt 0 ] && shift
  exec soc-server serve --port 8765 --static /opt/hayabusa-gui/web "$@"
fi
exec soc-server "$@"
