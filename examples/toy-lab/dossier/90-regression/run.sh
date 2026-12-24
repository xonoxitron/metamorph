#!/bin/sh
# Regression driver for the synthetic dossier. Builds and tests from the toy-lab directory.
set -eu

LAB_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
exec make -C "$LAB_DIR" regression
