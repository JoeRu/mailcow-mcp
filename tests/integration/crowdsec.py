"""Replays log lines through CrowdSec in a throwaway container without network."""

import json
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

IMAGE = "crowdsecurity/crowdsec:v1.8.3"
DEPLOY = Path(__file__).parents[2] / "deploy"

# The image contains the hub as one file. "cscli collections install" would go online.
# http-recidive is the strictest scenario of Mailcow-Crowdsec that reads nginx's log.
_SCRIPT = r"""
set -e
cp -r /staging/etc/crowdsec/. /etc/crowdsec/
mkdir -p /var/lib/crowdsec/data
cp -r /staging/var/lib/crowdsec/data/. /var/lib/crowdsec/data/
item() {
    yq -p json -o yaml ".$1.\"$2\".content" /etc/crowdsec/hub/.index.json >"/etc/crowdsec/$1/$3.yaml"
}
item parsers crowdsecurity/nginx-logs s01-parse/nginx-logs
item parsers crowdsecurity/http-logs s02-enrich/http-logs
for name in http-probing http-crawl-non_statics http-generic-bf nginx-req-limit-exceeded; do
    item scenarios "crowdsecurity/$name" "$name"
done
cat >/etc/crowdsec/scenarios/http-recidive.yaml <<'EOF'
type: leaky
name: local/http-recidive
description: "many refused requests in a day"
filter: "evt.Meta.service == 'http' && evt.Meta.http_status in ['404', '403', '400'] && evt.Parsed.static_ressource == 'false'"
groupby: "evt.Meta.source_ip"
capacity: 30
leakspeed: "24h"
labels:
  remediation: true
EOF
if [ -e /ours ]; then
    cp -r /ours/parsers/. /etc/crowdsec/parsers/
    cp /ours/scenarios/* /etc/crowdsec/scenarios/
fi
yq -i 'del(.api.server.online_client)' /etc/crowdsec/config.yaml
cscli machines add -a --force >/dev/null 2>&1
crowdsec -no-cs >/dev/null 2>&1 &
for _ in $(seq 60); do cscli lapi status >/dev/null 2>&1 && break; sleep 1; done
for file in /logs/*; do
    type=${file##*.}
    printf '\n@@@ explain %s\n' "$file"
    cscli explain --file "$file" --type "$type" -v 2>&1 | grep -v '^time='
    crowdsec -dsn "file://$file" -type "$type" -no-api >/tmp/out 2>&1 || cat /tmp/out
    printf '\n@@@ alerts %s\n' "$file"
    cscli alerts list -l 0 -o json
    cscli alerts delete --all >/dev/null 2>&1
    printf '\n@@@ errors %s\n' "$file"
    grep 'level=error' /tmp/out || true
done
"""  # noqa: E501


@dataclass
class Replay:
    parsed: dict[str, dict[str, str]]
    """What the parsers found, by line. Lines that no parser understood are missing."""
    alerts: list[tuple[str, str]]
    """Scenario and address."""
    errors: list[str]
    """What CrowdSec itself complained about."""


def replay(logs: dict[str, list[str]], ours: bool = True) -> dict[str, Replay]:
    """Return the result by name. A name is "<any>.<type>", with the type of the acquisition."""
    with tempfile.TemporaryDirectory() as directory:
        for name, lines in logs.items():
            (Path(directory) / name).write_text("\n".join(lines) + "\n")
        mounts = ["-v", f"{directory}:/logs:ro"]
        if ours:
            mounts += ["-v", f"{DEPLOY / 'crowdsec'}:/ours:ro"]
        output = subprocess.run(
            # Two test files can do this at the same time.
            ["docker", "run", "--rm", "--name", f"mcptest-crowdsec-{os.getpid()}", "--network=none"]
            + [*mounts, "--entrypoint", "bash", IMAGE, "-c", _SCRIPT],
            check=True,
            stdout=subprocess.PIPE,
            text=True,
            timeout=600,
        ).stdout
    parts = dict(re.findall(r"^@@@ (.+)\n((?:(?!@@@ ).*\n?)*)", output, re.M))
    results = {}
    for name in logs:
        parsed = {}
        for block in parts[f"explain /logs/{name}"].split("\nline: "):
            if "parser success" in block:
                line = block.removeprefix("line: ").splitlines()[0]
                parsed[line] = dict(re.findall(r"evt\.Meta\.(\w+) : (.*)", block))
        alerts = json.loads(parts[f"alerts /logs/{name}"]) or []
        found = [(alert["scenario"], alert["source"]["value"]) for alert in alerts]
        errors = parts[f"errors /logs/{name}"].split("\n")
        results[name] = Replay(parsed, found, [line for line in errors if line])
    return results
