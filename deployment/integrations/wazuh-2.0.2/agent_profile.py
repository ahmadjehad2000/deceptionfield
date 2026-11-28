"""Stage the qualified Wazuh 4.14.10 profile or check the installed local files."""
import argparse
import copy
import os
import re
import sys
from pathlib import Path
from xml.etree import ElementTree as ET

ARCHIVE = "/var/log/deceptionfield/observations.ndjson"
BUFFER = {"disabled": "no", "queue_size": "16384", "events_per_second": "1000"}
OPTION = "logcollector.queue_size"
COLLECTOR = re.compile(r"^[ \t]*logcollector\.queue_size[ \t]*=.*$", re.MULTILINE)
XML_NAME = "ossec.conf"
OPTIONS_NAME = "local_internal_options.conf"


def read_xml(content):
    # Wazuh permits multiple top-level ossec_config elements in one file.
    parser = ET.XMLParser(target=ET.TreeBuilder(insert_comments=True, insert_pis=True))
    root = ET.fromstring("<wrapper>" + content + "</wrapper>", parser=parser)
    if not root.findall("ossec_config") or any(
        isinstance(node.tag, str) and node.tag != "ossec_config" for node in root
    ):
        raise ValueError("expected Wazuh agent configuration")
    return root


def prepare(content, options, *, check):
    root = read_xml(content)
    buffers = root.findall("ossec_config/client_buffer")
    if len(buffers) != 1:
        raise ValueError("expected one client_buffer in this dedicated agent profile")
    for key, value in BUFFER.items():
        nodes = buffers[0].findall(key)
        if len(nodes) != 1:
            raise ValueError("expected one client_buffer/" + key)
        if check and (nodes[0].text or "").strip() != value:
            raise ValueError("incorrect client_buffer/" + key)
        nodes[0].text = value

    matches = [node for node in root.findall("ossec_config/localfile")
               if ARCHIVE in [(loc.text or "").strip() for loc in node.findall("location")]]
    if not matches and not check:
        stanza = ET.parse(Path(__file__).with_name("agent-localfile.xml")).getroot()
        root.find("ossec_config").append(copy.deepcopy(stanza.find("localfile")))
    elif len(matches) != 1 or len(matches[0].findall("location")) != 1 or [
        (item.tag, (item.text or "").strip()) for item in matches[0] if isinstance(item.tag, str)
    ] not in ([("location", ARCHIVE), ("log_format", "json")],
              [("log_format", "json"), ("location", ARCHIVE)]):
        raise ValueError("missing, duplicate or conflicting Deceptionfield archive input")

    configured = COLLECTOR.findall(options)
    if len(configured) > 1:
        raise ValueError("duplicate " + OPTION)
    setting = OPTION + "=16384"
    if check and (not configured or configured[0].split("=", 1)[1].strip() != "16384"):
        raise ValueError("incorrect " + OPTION)
    if configured:
        options = COLLECTOR.sub(setting, options)
    else:
        options = options.rstrip("\n") + "\n" + setting + "\n"
    return {XML_NAME: "".join(ET.tostring(node, encoding="unicode") for node in root),
            OPTIONS_NAME: options}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    stage = commands.add_parser("stage", help="prepare both files in a new private directory")
    stage.add_argument("source", type=Path)
    stage.add_argument("destination", type=Path)
    commands.add_parser("check", help="validate local on-disk profile").add_argument("source", type=Path)
    args = parser.parse_args()
    files = prepare((args.source / XML_NAME).read_text(encoding="utf-8"),
                    (args.source / OPTIONS_NAME).read_text(encoding="utf-8"),
                    check=args.command == "check")
    if args.command == "stage":
        prepare(files[XML_NAME], files[OPTIONS_NAME], check=True)
        if args.destination.exists():
            if all((args.destination / name).read_bytes() == data.encode() for name, data in files.items()):
                print("Staged files already match.")
                return
            raise ValueError("destination exists with different files; choose a fresh staging directory")
        args.destination.mkdir(mode=0o700, parents=True)
        for name, data in files.items():
            with (args.destination / name).open("xb") as stream:
                os.chmod(stream.name, 0o600)
                stream.write(data.encode())
        print("Staged forwarding configuration for review.")
    else:
        print("Local files match the two queue settings, send limit and dedicated JSON archive.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, ET.ParseError) as error:
        sys.exit(str(error))
