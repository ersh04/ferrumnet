#!/bin/sh
set -eu

CDPATH= cd -- "$(dirname -- "$0")/.."
exec cargo build --locked --release --features ui --bin ferrumnet-ui "$@"
