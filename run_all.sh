#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/src"
python3 make_synthetic_data.py
python3 pilot_stats.py
python3 run_experiment.py | tee ../results/run_log.txt
python3 make_figure.py
