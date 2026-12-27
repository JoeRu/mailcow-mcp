"""Answers of a CardDAV server, written as SOGo writes them."""

from xml.sax.saxutils import escape


def card(name: str = "Anna Weber", *lines: str) -> str:
    lines = lines or ("EMAIL;TYPE=work:a.weber@example.org",)
    return "\r\n".join(["BEGIN:VCARD", "VERSION:3.0", f"FN:{name}", *lines, "END:VCARD"])


def response(path: str, status: str = "200 OK", **values: str) -> str:
    """owner is XML, everything else is text."""
    names = {"name": "D:displayname", "owner": "D:owner", "card": "a:address-data"}
    properties = "".join(
        f"<{names[key]}>{value if key == 'owner' else escape(value)}</{names[key]}>"
        for key, value in values.items()
    )
    return (
        f"<D:response><D:href>{escape(path)}</D:href><D:propstat><D:status>HTTP/1.1 {status}"
        f"</D:status><D:prop>{properties}</D:prop></D:propstat></D:response>"
    )


def multistatus(*responses: str) -> bytes:
    return (
        '<?xml version="1.0" encoding="utf-8"?>\n<D:multistatus xmlns:D="DAV:" '
        'xmlns:a="urn:ietf:params:xml:ns:carddav">' + "".join(responses) + "</D:multistatus>"
    ).encode()
