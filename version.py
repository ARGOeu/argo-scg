import os

NAME = 'argo-scg'
VERSION = "0.75.0"

build_ver = os.environ.get('BUILD_VER')

def get_ver():
    try:
        for line in open(NAME + '.spec'):
            if "Version:" in line:
                return line.split()[1]

    except IOError:
        raise SystemExit(1)

if build_ver:
    vernum = build_ver
else:
    vernum = get_ver()
