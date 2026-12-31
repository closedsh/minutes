import os
import subprocess

import checks


def ping(host):
    return {"code": os.system("ping -c 1 " + host)}


def lookup(host):
    name = checks.hostname(host)
    out = subprocess.run(["nslookup", name], capture_output=True, text=True)
    return {"out": out.stdout}
