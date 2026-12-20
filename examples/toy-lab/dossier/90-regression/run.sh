#!/bin/sh
# Regression driver for the synthetic dossier. Runs from the toy-lab directory.
set -eu
cd "$(dirname "$0")/../.."
exec sh regression.sh
