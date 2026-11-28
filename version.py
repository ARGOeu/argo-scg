import os
from pathlib import Path

NAME = 'argo-scg'
VERSION = "0.75.0"

build_ver = os.environ.get('BUILD_VER')

def get_ver():
    specfile = Path(__file__).with_name(NAME.replace('-', '_') + '.spec')
    try:
        with specfile.open() as source:
            for line in source:
                if line.startswith("Version:"):
                    return line.split(":", 1)[1].strip()

    except FileNotFoundError:
        return VERSION

    raise ValueError(f"Version field is missing from {specfile}")

if build_ver:
    vernum = build_ver
else:
    vernum = get_ver()
