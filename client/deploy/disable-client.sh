#!/bin/sh
set -eu
exec /opt/dss/bin/python -I -B /opt/dss/share/dss/deploy/lifecycle.py disable "$@"
