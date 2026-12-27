#!/bin/sh
set -eu

CDPATH= cd -- "$(dirname -- "$0")/.."
exec cargo build --locked --release --bin ferrumnet-server "$@"
