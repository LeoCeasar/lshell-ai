#!/bin/sh
set -eu
exec /opt/dss/bin/python -I -B "$(dirname "$0")/activate.py" "$@"
