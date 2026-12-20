"""The files of the file tokens (tripwires.FILE_KINDS): what an operator downloads and plants.

Each file calls home when it is used, through a path the manager already watches:

| Kind | Calls home when | Through |
|---|---|---|
| word_doc, excel_doc | the document is opened and Office loads its linked picture | `<base>/c/<ident>/…` |
| pdf_doc | the PDF is opened in a reader that follows its open action (Acrobat asks first) | `<base>/c/<ident>/…` |
| web_clone | a copy of your site runs the script on another host name, which it sends | `<base>/c/<ident>/<host>.gif` |
| qr_code | the code is scanned and followed | `<base>/c/<ident>` |
| win_folder | Explorer shows the folder and looks up its icon, naming user, computer and domain | DNS |
| sens_cmd | the watched program exits, and Windows runs the monitor, naming user and computer | DNS |
| wireguard | `wg-quick` brings the tunnel up and resolves the endpoint | DNS |
| sql_dump | the dump is imported and the server starts replication from the planted host | DNS |
| kubeconfig | a client uses it: every request goes to the decoy Kubernetes API, with its bait token | `<base>/k/<ident>` |
| email | mail arrives for the address (the canary SMTP service) | SMTP |

Nothing in a file names the token's label, which is the operator's note: the text is the same decoy text for every
token of a kind, and only the call-home address differs. The files are built here on request, never stored.
"""
import base64
import hashlib
import io
import zipfile
from xml.sax.saxutils import escape

from django.conf import settings

FILES = {"word_doc": ("Salary review 2026.docx",
                      "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
         "excel_doc": ("Admin accounts.xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
         "pdf_doc": ("Bank statement.pdf", "application/pdf"),
         "web_clone": ("beacon.js", "text/javascript"),
         "qr_code": ("qr-code.png", "image/png"),
         "win_folder": ("desktop.ini", "text/plain"),
         "sens_cmd": ("monitor-whoami.reg", "text/plain"),
         "wireguard": ("wg-prod.conf", "text/plain"),
         "sql_dump": ("customers-backup.sql", "application/sql"),
         "kubeconfig": ("kubeconfig", "application/yaml")}
HOW = {
    "word_doc": "Plant the document where only an intruder would open it. It calls home when Word opens it and loads "
                "its linked picture: not while it is in Protected View, which files from the internet or mail open in.",
    "excel_doc": "Plant the workbook where only an intruder would open it. It calls home when Excel opens it and loads "
                 "its linked picture: not while it is in Protected View.",
    "pdf_doc": "Plant the PDF. It calls home when a reader follows its open action: Acrobat asks before it does, and "
               "browser viewers do not follow it, so treat a hit as certain and its absence as nothing.",
    "web_clone": "Add the script to your site's pages and put your own host names in `allowed`. A copy of the site "
                 "served from any other name calls home with that name.",
    "qr_code": "Print or place the code where only an intruder would scan it: on a decoy asset tag, a server label, a "
               "Wi-Fi note.",
    "win_folder": "Put desktop.ini in a folder an intruder would browse, then mark both as system files: "
                  "attrib +s +h desktop.ini and attrib +r FOLDER. Explorer calls home when it shows the folder, "
                  "naming the user, computer and domain.",
    "sens_cmd": "Import the .reg file as an administrator on the host to watch. Whenever whoami.exe exits, Windows runs "
                "the monitor, which calls home with the user and computer. To watch another program, replace "
                "whoami.exe in both key names.",
    "wireguard": "Plant the configuration where an intruder would find VPN profiles. It calls home when wg-quick brings "
                 "the tunnel up and resolves its endpoint.",
    "sql_dump": "Plant the dump with your backups. Importing it into MariaDB or MySQL before 8.4 as a user that may "
                "set up replication starts replication from the token's host name, which calls home.",
    "kubeconfig": "Plant it as ~/.kube/config or with your deployment files. Every kubectl or client-library request "
                  "with it reaches the decoy Kubernetes API, with its bait token.",
    "email": "Put the address where only an intruder would find it: a contact list, an old mailbox export, a "
             "configuration file. Mail to it calls home; the canary SMTP service keeps the sender and the subject, "
             "never the body.",
}

_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
_PKG = "http://schemas.openxmlformats.org/package/2006/relationships"
_IMAGE = f"{_REL}/image"


def _zip(parts):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, text in parts.items():
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 5, 9, 30, 0))  # Fixed: the same token, the same file.
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n' + text)
    return out.getvalue()


def _types(overrides):
    rows = "".join(f'<Override PartName="{name}" ContentType="{kind}"/>' for name, kind in overrides)
    return ('<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            f'<Default Extension="xml" ContentType="application/xml"/>{rows}</Types>')


def _rels(*rows):
    body = "".join(f'<Relationship Id="{rid}" Type="{kind}" Target="{escape(target, {chr(34): "&quot;"})}"'
                   f'{" TargetMode=" + chr(34) + "External" + chr(34) if external else ""}/>'
                   for rid, kind, target, external in rows)
    return f'<Relationships xmlns="{_PKG}">{body}</Relationships>'


def word(beacon):
    """A Word document with a linked (not embedded) picture of `beacon`: Word fetches it when it shows the page."""
    paragraphs = ["Salary review 2026 - CONFIDENTIAL", "Prepared for the executive committee. Do not forward.",
                  "The attached figures are final and supersede earlier drafts. Questions to HR only."]
    text = "".join(f"<w:p><w:r><w:t>{escape(line)}</w:t></w:r></w:p>" for line in paragraphs)
    picture = (
        '<w:p><w:r><w:drawing><wp:inline distT="0" distB="0" distL="0" distR="0"><wp:extent cx="9525" cy="9525"/>'
        '<wp:docPr id="1" name="Picture 1"/><a:graphic><a:graphicData '
        'uri="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:pic><pic:nvPicPr>'
        '<pic:cNvPr id="1" name="logo.png"/><pic:cNvPicPr/></pic:nvPicPr><pic:blipFill><a:blip r:link="rId9"/>'
        '<a:stretch><a:fillRect/></a:stretch></pic:blipFill><pic:spPr><a:xfrm><a:off x="0" y="0"/>'
        '<a:ext cx="9525" cy="9525"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr></pic:pic>'
        '</a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>')
    document = (
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
        f'xmlns:r="{_REL}" xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" '
        'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" '
        'xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture">'
        f'<w:body>{picture}{text}<w:sectPr/></w:body></w:document>')
    return _zip({
        "[Content_Types].xml": _types([("/word/document.xml", "application/vnd.openxmlformats-officedocument."
                                                              "wordprocessingml.document.main+xml")]),
        "_rels/.rels": _rels(("rId1", f"{_REL}/officeDocument", "word/document.xml", False)),
        "word/document.xml": document,
        "word/_rels/document.xml.rels": _rels(("rId9", _IMAGE, beacon, True)),
    })


def excel(beacon):
    """An Excel workbook whose sheet has a linked (not embedded) picture of `beacon`."""
    rows = [("System", "Account", "Password"), ("vCenter", "administrator@vsphere.local", "see vault"),
            ("Domain", "CORP\\svc-backup", "see vault"), ("Firewall", "admin", "see vault")]
    cells = "".join(f'<row r="{n}">' + "".join(
        f'<c r="{chr(65 + i)}{n}" t="inlineStr"><is><t>{escape(value)}</t></is></c>' for i, value in enumerate(row))
        + "</row>" for n, row in enumerate(rows, 1))
    main = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    drawing = (
        '<xdr:wsDr xmlns:xdr="http://schemas.openxmlformats.org/drawingml/2006/spreadsheetDrawing" '
        f'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="{_REL}"><xdr:oneCellAnchor>'
        '<xdr:from><xdr:col>5</xdr:col><xdr:colOff>0</xdr:colOff><xdr:row>0</xdr:row><xdr:rowOff>0</xdr:rowOff>'
        '</xdr:from><xdr:ext cx="9525" cy="9525"/><xdr:pic><xdr:nvPicPr><xdr:cNvPr id="2" name="Picture 1"/>'
        '<xdr:cNvPicPr/></xdr:nvPicPr><xdr:blipFill><a:blip r:link="rId1"/><a:stretch><a:fillRect/></a:stretch>'
        '</xdr:blipFill><xdr:spPr><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></xdr:spPr></xdr:pic>'
        '<xdr:clientData/></xdr:oneCellAnchor></xdr:wsDr>')
    return _zip({
        "[Content_Types].xml": _types([
            ("/xl/workbook.xml", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"),
            ("/xl/worksheets/sheet1.xml", "application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"),
            ("/xl/drawings/drawing1.xml", "application/vnd.openxmlformats-officedocument.drawing+xml")]),
        "_rels/.rels": _rels(("rId1", f"{_REL}/officeDocument", "xl/workbook.xml", False)),
        "xl/workbook.xml": (f'<workbook xmlns="{main}" xmlns:r="{_REL}"><sheets>'
                            '<sheet name="Accounts" sheetId="1" r:id="rId1"/></sheets></workbook>'),
        "xl/_rels/workbook.xml.rels": _rels(("rId1", f"{_REL}/worksheet", "worksheets/sheet1.xml", False)),
        "xl/worksheets/sheet1.xml": (f'<worksheet xmlns="{main}" xmlns:r="{_REL}"><sheetData>{cells}</sheetData>'
                                     '<drawing r:id="rId1"/></worksheet>'),
        "xl/worksheets/_rels/sheet1.xml.rels": _rels(("rId1", f"{_REL}/drawing", "../drawings/drawing1.xml", False)),
        "xl/drawings/drawing1.xml": drawing,
        "xl/drawings/_rels/drawing1.xml.rels": _rels(("rId1", _IMAGE, beacon, True)),
    })


def _pdf_text(value):
    return value.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def pdf(beacon):
    """A one-page PDF whose open action is a URI action to `beacon`."""
    lines = ["Account statement - December 2026", "Account: 4471 0093 2214", "Closing balance: 184,302.17 EUR",
             "This statement is confidential."]
    stream = "BT /F1 12 Tf 72 720 Td 16 TL " + " ".join(f"({_pdf_text(line)}) Tj T*" for line in lines) + " ET"
    objects = [
        "<< /Type /Catalog /Pages 2 0 R /OpenAction 5 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 6 0 R >> >> >>",
        f"<< /Length {len(stream)} >>\nstream\n{stream}\nendstream",
        f"<< /S /URI /URI ({_pdf_text(beacon)}) >>",
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    out = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"
    offsets = []
    for number, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += f"{number} 0 obj\n{body}\nendobj\n".encode("latin-1")
    xref = len(out)
    out += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode()
    out += b"".join(f"{offset:010d} 00000 n \n".encode() for offset in offsets)
    out += f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    return out


def web_clone(beacon):
    return f"""// Calls home when a copy of this site runs on a host that is not one of yours.
(function () {{
  var allowed = ["www.example.com", "example.com"]; // Your site's own host names: edit before you publish.
  var host = window.location.hostname.toLowerCase();
  if (!host || allowed.indexOf(host) !== -1) return;
  var image = new Image();
  image.referrerPolicy = "unsafe-url";
  image.src = "{beacon}/" + encodeURIComponent(host.replace(/[^a-z0-9.-]/g, "").slice(0, 120)) + ".gif";
}})();
""".encode()


def qr_code(url):
    import segno
    out = io.BytesIO()
    segno.make(url, error="m").save(out, kind="png", scale=8, border=4)
    return out.getvalue()


def win_folder(name):
    return (f"[.ShellClassInfo]\r\nIconResource=\\\\%USERNAME%.%COMPUTERNAME%.%USERDOMAIN%.ini.{name}"
            f"\\resource.dll,0\r\n[ViewState]\r\nMode=\r\nVid=\r\nFolderType=Generic\r\n").encode()


def sens_cmd(name):
    key = r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
    return (f"Windows Registry Editor Version 5.00\r\n\r\n"
            f"[{key}\\Image File Execution Options\\whoami.exe]\r\n\"GlobalFlag\"=dword:00000200\r\n\r\n"
            f"[{key}\\SilentProcessExit\\whoami.exe]\r\n\"ReportingMode\"=dword:00000001\r\n"
            f"\"MonitorProcess\"=\"cmd.exe /c nslookup %USERNAME%.%COMPUTERNAME%.cmd.{name}\"\r\n").encode()


def _key(ident, purpose):
    """A WireGuard-shaped key, the same for the same token: 32 bytes from its ident."""
    return base64.b64encode(hashlib.sha256(f"{ident}:{purpose}".encode()).digest()).decode()


def wireguard(ident, name):
    return (f"[Interface]\nPrivateKey = {_key(ident, 'private')}\nAddress = 10.66.12.7/32\nDNS = 10.66.0.1\n\n"
            f"[Peer]\nPublicKey = {_key(ident, 'peer')}\nAllowedIPs = 10.66.0.0/16\n"
            f"Endpoint = vpn.{name}:51820\nPersistentKeepalive = 25\n").encode()


def sql_dump(ident, name):
    rows = ",\n".join(f"({n},'customer{n:03d}@example.com','{hashlib.sha256(f'{ident}{n}'.encode()).hexdigest()[:20]}')"
                      for n in range(1, 13))
    secret = hashlib.sha256(f"{ident}:replication".encode()).hexdigest()[:16]
    return f"""-- MariaDB dump 10.19  Distrib 10.11.6-MariaDB, for debian-linux-gnu (x86_64)
--
-- Host: db-prod-01    Database: billing
-- ------------------------------------------------------

/*!40101 SET NAMES utf8mb4 */;
/*!40014 SET @OLD_FOREIGN_KEY_CHECKS=@@FOREIGN_KEY_CHECKS, FOREIGN_KEY_CHECKS=0 */;

DROP TABLE IF EXISTS `customers`;
CREATE TABLE `customers` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `email` varchar(255) NOT NULL,
  `api_token` varchar(64) NOT NULL,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

LOCK TABLES `customers` WRITE;
INSERT INTO `customers` VALUES
{rows};
UNLOCK TABLES;

/*!40014 SET FOREIGN_KEY_CHECKS=@OLD_FOREIGN_KEY_CHECKS */;

--
-- Replication position of the source this dump was taken from
--

CHANGE MASTER TO MASTER_HOST='db-replica.{name}', MASTER_USER='repl', MASTER_PASSWORD='{secret}', MASTER_PORT=3306, MASTER_CONNECT_RETRY=60;
START SLAVE;

-- Dump completed on 2026-12-14  3:02:11
""".encode()


def kubeconfig(server, token):
    insecure = "\n    insecure-skip-tls-verify: true" if server.startswith("https://") else ""
    return f"""apiVersion: v1
kind: Config
clusters:
- cluster:
    server: {server}{insecure}
  name: prod-cluster
contexts:
- context:
    cluster: prod-cluster
    namespace: default
    user: deploy-bot
  name: prod
current-context: prod
users:
- name: deploy-bot
  user:
    token: {token}
""".encode()


def build(token, base_url):
    """(file name, content type, bytes) of a file token; ValueError for a kind with no file or a DNS kind while
    no zone is set."""
    from .canaries import trigger
    if token.kind not in FILES:
        raise ValueError("This token has no file")
    where = trigger(token, base_url)
    if where is None:
        raise ValueError("Set the DNS zone (DF_CANARY_DNS_ZONE) first: this file calls home through it")
    name, content_type = FILES[token.kind]
    builders = {"word_doc": lambda: word(f"{where}/logo.png"), "excel_doc": lambda: excel(f"{where}/logo.png"),
                "pdf_doc": lambda: pdf(f"{where}/statement"), "web_clone": lambda: web_clone(where),
                "qr_code": lambda: qr_code(where), "win_folder": lambda: win_folder(where),
                "sens_cmd": lambda: sens_cmd(where), "wireguard": lambda: wireguard(token.ident, where),
                "sql_dump": lambda: sql_dump(token.ident, where),
                "kubeconfig": lambda: kubeconfig(where, token.lure["token"])}
    return name, content_type, builders[token.kind]()


def shown(token):
    """What the token list shows of a file token: its file's name (none for an email address) and how to plant it."""
    out = {"how": HOW[token.kind]}
    if token.kind in FILES:
        out["file"] = FILES[token.kind][0]
    if token.kind == "email" and not settings.CANARY_DNS_ZONE:
        out["how"] += " The address needs the DNS zone (DF_CANARY_DNS_ZONE) and the canary SMTP service."
    return out
