#!/usr/bin/env bash
cd "$(dirname "$0")"
nice -n 19 ~/ml-venv/bin/python uop_v8.py > run3.log 2> run3.err
nice -n 19 ~/ml-venv/bin/python uop_v8_loco.py > loco3.log 2> loco3.err
echo ALL_DONE >> loco3.log
