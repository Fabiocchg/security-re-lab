#!/bin/sh
set -eu
case $0 in
    */*) directory=${0%/*} ;;
    *)   directory=. ;;
esac
python3 -IBS "$directory/skill_forge.py" "$@"
