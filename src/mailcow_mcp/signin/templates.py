"""The pages that users see: sign-in and errors, in English and German.

All values are escaped here. The pages load nothing and work without JavaScript.
"""

import base64
import hashlib
import re
from dataclasses import dataclass, replace
from enum import Enum
from html import escape
from typing import Literal

from starlette.requests import Request
from starlette.responses import HTMLResponse, Response

from mailcow_mcp.config import Grant, Permission
from mailcow_mcp.signin.method import Reason

Language = Literal["en", "de"]


class Problem(Enum):
    """Why there is no sign-in page. Each has a text called problem_<value>."""

    REFUSED = "refused"
    """The application's request is not valid."""
    EXPIRED = "expired"
    """The sign-in cannot go on. The page must not say why."""
    FOREIGN = "foreign"
    """The form does not come from our page, or it was changed."""
    UNAVAILABLE = "unavailable"
    SETUP = "setup"
    """The proxy does not report the user's address."""


# The texts are HTML. Values are escaped before they are filled in.
TEXTS: dict[Language, dict[str, str]] = {
    "en": {
        "title": "Allow access to your mailbox",
        "error_title": "Error: {title}",
        "intro": "An application wants to access your mailbox on <strong>{host}</strong>.",
        "who": "Who gets access",
        "name": "Name",
        "name_note": "chosen by the application, not verified",
        "no_name": "The application did not give a name",
        "publisher": "Published by",
        "target": "Access is sent to",
        "loopback": "<strong>an application on this computer</strong> ({host})",
        "warning": "<strong>It is not known who runs this application.</strong> Continue only "
        "if you have just started this connection yourself.",
        "warning_published": "This server knows only that <strong>{publisher}</strong> describes "
        "this application, not who runs it. Continue only if you know this address and have just "
        "started this connection yourself.",
        "warning_elsewhere": "<strong>Access is sent to {target}, not to {publisher}.</strong>",
        "mailbox": "Mailbox address",
        "password": "App password",
        "password_help": "Do not use your main password. Create an app password for this "
        "application in mailcow. Under “Allowed protocols”, select only IMAP.",
        "password_help_send": "Do not use your main password. Create an app password for this "
        "application in mailcow. Under “Allowed protocols”, select only IMAP, plus SMTP if the "
        "application may send mail.",
        "password_help_filters": "Do not use your main password. Create an app password for this "
        "application in mailcow. Under “Allowed protocols”, select only IMAP, plus Sieve if you "
        "tick “Manage filters”.",
        "password_help_send_filters": "Do not use your main password. Create an app password for "
        "this application in mailcow. Under “Allowed protocols”, select only IMAP, plus SMTP if "
        "the application may send mail, and Sieve if you tick “Manage filters”.",
        # A sentence at the end, instead of twice as many texts for the password.
        "password_help_contacts": "For “Read contacts”, also select DAV.",
        "password_link": "Open app passwords in mailcow (new tab)",
        "permissions": "What the application may do",
        "read": "Read",
        "read_help": "See folders, messages and attachments, and search your mail. Always "
        "included.",
        "organise": "Organise",
        "organise_help": "Mark messages, move them to other folders of yours or to the trash, "
        "create, rename and subscribe to folders, move folders to the trash, and save drafts. "
        "Cannot delete anything permanently.",
        "send": "Send",
        "send_help": "Send, answer and forward mail in your name. Includes “Organise”.",
        "filters": "Manage filters",
        "filters_help": "Read, create, change and delete your mail filters. Needs an app password "
        "with Sieve. <strong>Filters keep working after the access has ended.</strong> They cannot "
        "forward, reject or delete mail.",
        "filters_help_send": "Read, create, change and delete your mail filters. Needs an app "
        "password with Sieve. <strong>Filters keep working after the access has ended.</strong> "
        "Together with “Send”, they can also answer mail automatically, even after the access has "
        "ended. They cannot forward, reject or delete mail.",
        "contacts": "Read contacts",
        "contacts_help": "The application can search your address books and the address list of "
        "your domain. What it finds goes to its provider. This needs an app password that also "
        "allows DAV. <strong>DAV also opens your calendar.</strong> This add-on does not use it.",
        "lasting": "The access lasts until it is ended. This server keeps the app password "
        "stored encrypted. To end the access, delete the app password in mailcow.",
        "allow": "Allow access",
        "allow_what": "Allow: {may}",
        "allowed": "Allowed: {may}",
        "may_read": "only read",
        "may_organise": "read and organise",
        "may_send": "read, organise and send",
        "may_filters": ", manage filters",
        "may_contacts": ", read contacts",
        "checking": "Checking…",
        "cancel": "Cancel",
        "bad_credentials": "Sign-in failed",
        "bad_credentials_help": "Address or app password is wrong, or the app password is not "
        "allowed to use IMAP.",
        "bad_credentials_link": "Check address and app password",
        "smtp_not_allowed": "This app password cannot send mail",
        "smtp_not_allowed_help": "Use an app password with IMAP and SMTP, or remove the tick at "
        "“Send”.",
        "smtp_not_allowed_link": "Enter another app password",
        "smtp_not_allowed_help_filters": "Use an app password with IMAP, SMTP and Sieve, or "
        "remove the tick at “Send”.",
        "main_password": "This password allows too much",
        "main_password_help": "It is your main password, or an app password that also allows "
        "Sieve. Sieve is a protocol for mail filters, which this application does not need. "
        "Nothing was stored. Create an app password with only IMAP, plus SMTP for sending.",
        "main_password_link": "Enter another app password",
        # With filters, Sieve is wanted, so the text above would mislead.
        "main_password_help_filters": "It is your main password, or an app password that also "
        "allows POP3. POP3 is another way to fetch mail, which this application does not need. "
        "Nothing was stored. Create an app password with only IMAP and Sieve, plus SMTP for "
        "sending.",
        # If POP3 is disabled for a mailbox, its main password looks like this, too.
        "sieve_not_ticked": "This password also allows Sieve",
        "sieve_not_ticked_help": "If this is the main password of your mailbox, do not use it "
        "here. Create an app password in mailcow instead. Sieve is the protocol for mail filters. "
        "Nothing was stored. If it is an app password, tick “Manage filters” if the application "
        "may manage your filters. Otherwise create an app password without Sieve: under “Allowed "
        "protocols”, select only IMAP, plus SMTP for sending.",
        "sieve_not_ticked_help_off": "If this is the main password of your mailbox, do not use it "
        "here. Create an app password in mailcow instead. Sieve is the protocol for mail "
        "filters, which this server does not let applications manage. Nothing was stored. The app "
        "password must not allow Sieve: under “Allowed protocols”, select only IMAP, plus "
        "SMTP for sending.",
        "sieve_not_ticked_link": "Go to “Manage filters”",
        "sieve_not_ticked_link_off": "Enter the app password again",
        "sieve_not_allowed": "This app password does not allow Sieve",
        "sieve_not_allowed_help": "“Manage filters” needs it. Nothing was stored. In mailcow, "
        "select Sieve under “Allowed protocols” of the app password, or remove the tick at "
        "“Manage filters”.",
        "sieve_not_allowed_link": "Enter the app password again",
        "dav_not_allowed": "This app password does not allow DAV",
        "dav_not_allowed_help": "“Read contacts” needs it. Nothing was stored. In mailcow, "
        "select DAV under “Allowed protocols” of the app password, or remove the tick at "
        "“Read contacts”.",
        "dav_not_allowed_link": "Enter the app password again",
        "contacts_unavailable": "No contacts for this mailbox",
        "contacts_unavailable_help": "This mail server offers no contacts for your mailbox. "
        "Nothing was stored. Remove the tick at “Read contacts” and sign in again. Mail works "
        "without it.",
        "contacts_unavailable_link": "Go to “Read contacts”",
        "temporary": "The mail server did not answer in time",
        "temporary_help": "Your password could not be checked, and nothing was stored. Wait a "
        "moment and try again.",
        "busy": "Not checked yet",
        "busy_help": "The previous attempt is still being checked. Please wait a few seconds "
        "and try again.",
        "problem_title": "Sign-in not possible",
        "problem_refused": "The application sent a request that this server cannot accept. Close "
        "this page and try to connect again from the application.",
        "problem_expired": "This sign-in is no longer valid. Sign-ins must be finished within 10 "
        "minutes and in the browser in which they were started. Go back to the application and "
        "connect again.",
        "problem_foreign": "The form could not be accepted, because it was changed or did not "
        "come from this page. Nothing was checked or stored. Go back to the application and "
        "connect again.",
        "problem_unavailable": "The server cannot complete the sign-in at the moment. Wait a "
        "moment and connect again from the application.",
        "problem_setup": "The server is not set up completely: its web server does not report "
        "your network address. Please tell the administrator. Your password was not checked.",
        "detail": "Technical detail:",
        "receives": "The application receives answers at <strong>{host}</strong>.",
        "return": "Return to the application",
        "done_title": "Back to the application",
        "done": "You are being taken to {target}. If nothing happens, use the link.",
        "continue": "Continue",
    },
    "de": {
        "title": "Zugriff auf Ihr Postfach erlauben",
        "error_title": "Fehler: {title}",
        "intro": "Eine Anwendung möchte auf Ihr Postfach bei <strong>{host}</strong> zugreifen.",
        "who": "Wer Zugriff erhält",
        "name": "Name",
        "name_note": "von der Anwendung gewählt, nicht geprüft",
        "no_name": "Die Anwendung hat keinen Namen angegeben",
        "publisher": "Veröffentlicht von",
        "target": "Der Zugriff geht an",
        "loopback": "<strong>eine Anwendung auf diesem Computer</strong> ({host})",
        "warning": "<strong>Es ist nicht bekannt, wer diese Anwendung betreibt.</strong> Fahren "
        "Sie nur fort, wenn Sie diese Verbindung gerade selbst gestartet haben.",
        "warning_published": "Dieser Server weiß nur, dass <strong>{publisher}</strong> diese "
        "Anwendung beschreibt, aber nicht, wer sie betreibt. Fahren Sie nur fort, wenn Sie diese "
        "Adresse kennen und diese Verbindung gerade selbst gestartet haben.",
        "warning_elsewhere": "<strong>Der Zugriff geht an {target}, nicht an {publisher}.</strong>",
        "mailbox": "E-Mail-Adresse des Postfachs",
        "password": "App-Passwort",
        "password_help": "Verwenden Sie nicht Ihr Hauptpasswort. Erstellen Sie in mailcow ein "
        "App-Passwort für diese Anwendung. Wählen Sie bei „Zugelassene Protokolle“ nur IMAP.",
        "password_help_send": "Verwenden Sie nicht Ihr Hauptpasswort. Erstellen Sie in mailcow "
        "ein App-Passwort für diese Anwendung. Wählen Sie bei „Zugelassene Protokolle“ nur IMAP "
        "und zusätzlich SMTP, wenn die Anwendung E-Mails senden darf.",
        "password_help_filters": "Verwenden Sie nicht Ihr Hauptpasswort. Erstellen Sie in "
        "mailcow ein App-Passwort für diese Anwendung. Wählen Sie bei „Zugelassene Protokolle“ "
        "nur IMAP und zusätzlich Sieve, wenn Sie „Filter verwalten“ ankreuzen.",
        "password_help_send_filters": "Verwenden Sie nicht Ihr Hauptpasswort. Erstellen Sie in "
        "mailcow ein App-Passwort für diese Anwendung. Wählen Sie bei „Zugelassene Protokolle“ "
        "nur IMAP und zusätzlich SMTP, wenn die Anwendung E-Mails senden darf, und Sieve, wenn "
        "Sie „Filter verwalten“ ankreuzen.",
        "password_help_contacts": "Für „Kontakte lesen“ wählen Sie auch DAV.",
        "password_link": "App-Passwörter in mailcow öffnen (neuer Tab)",
        "permissions": "Was die Anwendung darf",
        "read": "Lesen",
        "read_help": "Ordner, Nachrichten und Anhänge ansehen und Ihre E-Mails durchsuchen. "
        "Immer enthalten.",
        "organise": "Organisieren",
        "organise_help": "Nachrichten markieren, in andere eigene Ordner oder in den Papierkorb "
        "verschieben, Ordner anlegen, umbenennen, abonnieren und in den Papierkorb verschieben "
        "und Entwürfe speichern. Kann nichts endgültig löschen.",
        "send": "Senden",
        "send_help": "E-Mails in Ihrem Namen senden, beantworten und weiterleiten. Schließt "
        "„Organisieren“ ein.",
        "filters": "Filter verwalten",
        "filters_help": "Ihre E-Mail-Filter lesen, anlegen, ändern und löschen. Benötigt ein "
        "App-Passwort mit Sieve. <strong>Filter wirken weiter, auch wenn der Zugriff beendet "
        "ist.</strong> Die Filter können keine E-Mails weiterleiten, abweisen oder löschen.",
        "filters_help_send": "Ihre E-Mail-Filter lesen, anlegen, ändern und löschen. Benötigt ein "
        "App-Passwort mit Sieve. <strong>Filter wirken weiter, auch wenn der Zugriff beendet "
        "ist.</strong> Zusammen mit „Senden“ können sie auch automatisch antworten, auch nach dem "
        "Ende des Zugriffs. Die Filter können keine E-Mails weiterleiten, abweisen oder löschen.",
        "contacts": "Kontakte lesen",
        "contacts_help": "Die Anwendung kann Ihre Adressbücher und die Adressliste Ihrer Domain "
        "durchsuchen. Was sie findet, geht an ihren Anbieter. Dafür muss das App-Passwort auch "
        "DAV erlauben. <strong>DAV öffnet auch Ihren Kalender.</strong> Dieses Add-on nutzt ihn "
        "nicht.",
        "lasting": "Der Zugriff gilt, bis er beendet wird. Das App-Passwort wird auf diesem "
        "Server verschlüsselt gespeichert. Um den Zugriff zu beenden, müssen Sie das "
        "App-Passwort in mailcow löschen.",
        "allow": "Zugriff erlauben",
        "allow_what": "Erlauben: {may}",
        "allowed": "Erlaubt: {may}",
        "may_read": "nur lesen",
        "may_organise": "lesen und organisieren",
        "may_send": "lesen, organisieren und senden",
        "may_filters": ", Filter verwalten",
        "may_contacts": ", Kontakte lesen",
        "checking": "Wird geprüft…",
        "cancel": "Abbrechen",
        "bad_credentials": "Anmeldung fehlgeschlagen",
        "bad_credentials_help": "Adresse oder App-Passwort ist falsch, oder das App-Passwort ist "
        "nicht für IMAP zugelassen.",
        "bad_credentials_link": "Adresse und App-Passwort prüfen",
        "smtp_not_allowed": "Mit diesem App-Passwort können keine E-Mails gesendet werden",
        "smtp_not_allowed_help": "Verwenden Sie ein App-Passwort mit IMAP und SMTP, oder "
        "entfernen Sie das Häkchen bei „Senden“.",
        "smtp_not_allowed_link": "Anderes App-Passwort eingeben",
        "smtp_not_allowed_help_filters": "Verwenden Sie ein App-Passwort mit IMAP, SMTP und "
        "Sieve, oder entfernen Sie das Häkchen bei „Senden“.",
        "main_password": "Dieses Passwort erlaubt zu viel",
        "main_password_help": "Es ist Ihr Hauptpasswort oder ein App-Passwort, das auch Sieve "
        "erlaubt. Sieve ist ein Protokoll für E-Mail-Filter, das diese Anwendung nicht braucht. "
        "Es wurde nichts gespeichert. Erstellen Sie ein App-Passwort nur mit IMAP und zum Senden "
        "zusätzlich SMTP.",
        "main_password_link": "Anderes App-Passwort eingeben",
        "main_password_help_filters": "Es ist Ihr Hauptpasswort oder ein App-Passwort, das auch "
        "POP3 erlaubt. POP3 ist ein weiterer Weg, E-Mails abzurufen, den diese Anwendung nicht "
        "braucht. Es wurde nichts gespeichert. Erstellen Sie ein App-Passwort nur mit IMAP und "
        "Sieve und zum Senden zusätzlich SMTP.",
        "sieve_not_ticked": "Dieses Passwort erlaubt auch Sieve",
        "sieve_not_ticked_help": "Wenn dies das Hauptpasswort Ihres Postfachs ist, verwenden Sie "
        "es hier nicht. Erstellen Sie stattdessen in mailcow ein App-Passwort. Sieve ist das "
        "Protokoll für E-Mail-Filter. Es wurde nichts gespeichert. Wenn es ein App-Passwort ist, "
        "kreuzen Sie „Filter verwalten“ an, falls die Anwendung Ihre Filter verwalten darf. "
        "Andernfalls erstellen Sie ein App-Passwort ohne Sieve: Wählen Sie bei "
        "„Zugelassene Protokolle“ nur IMAP und zum Senden zusätzlich SMTP.",
        "sieve_not_ticked_help_off": "Wenn dies das Hauptpasswort Ihres Postfachs ist, verwenden "
        "Sie es hier nicht. Erstellen Sie stattdessen in mailcow ein App-Passwort. Sieve ist das "
        "Protokoll für E-Mail-Filter, die Anwendungen auf diesem Server nicht verwalten "
        "dürfen. Es wurde nichts gespeichert. Das App-Passwort darf Sieve nicht "
        "erlauben: Wählen Sie bei „Zugelassene Protokolle“ nur IMAP und zum Senden "
        "zusätzlich SMTP.",
        "sieve_not_ticked_link": "Zu „Filter verwalten“",
        "sieve_not_ticked_link_off": "App-Passwort erneut eingeben",
        "sieve_not_allowed": "Dieses App-Passwort erlaubt kein Sieve",
        "sieve_not_allowed_help": "„Filter verwalten“ benötigt es. Es wurde nichts gespeichert. "
        "Wählen Sie in mailcow beim App-Passwort unter „Zugelassene Protokolle“ Sieve aus, oder "
        "entfernen Sie das Häkchen bei „Filter verwalten“.",
        "sieve_not_allowed_link": "App-Passwort erneut eingeben",
        "dav_not_allowed": "Dieses App-Passwort erlaubt kein DAV",
        "dav_not_allowed_help": "„Kontakte lesen“ benötigt es. Es wurde nichts gespeichert. "
        "Wählen Sie in mailcow unter „Zugelassene Protokolle“ des App-Passworts DAV, oder "
        "entfernen Sie das Häkchen bei „Kontakte lesen“.",
        "dav_not_allowed_link": "App-Passwort erneut eingeben",
        "contacts_unavailable": "Keine Kontakte für dieses Postfach",
        "contacts_unavailable_help": "Dieser Mailserver bietet für Ihr Postfach keine Kontakte. "
        "Es wurde nichts gespeichert. Entfernen Sie das Häkchen bei „Kontakte lesen“ und melden "
        "Sie sich erneut an. E-Mail funktioniert ohne.",
        "contacts_unavailable_link": "Zu „Kontakte lesen“",
        "temporary": "Der Mailserver hat nicht rechtzeitig geantwortet",
        "temporary_help": "Ihr Passwort konnte nicht geprüft werden, und es wurde nichts "
        "gespeichert. Warten Sie einen Moment und versuchen Sie es erneut.",
        "busy": "Noch nicht geprüft",
        "busy_help": "Der vorherige Versuch wird noch geprüft. Bitte warten Sie einige Sekunden "
        "und versuchen Sie es erneut.",
        "problem_title": "Anmeldung nicht möglich",
        "problem_refused": "Die Anwendung hat eine Anfrage gesendet, die dieser Server nicht "
        "annehmen kann. Schließen Sie diese Seite und stellen Sie die Verbindung in der "
        "Anwendung erneut her.",
        "problem_expired": "Diese Anmeldung ist nicht mehr gültig. Anmeldungen müssen innerhalb "
        "von 10 Minuten und in dem Browser abgeschlossen werden, in dem sie begonnen wurden. "
        "Gehen Sie zurück zur Anwendung und stellen Sie die Verbindung erneut her.",
        "problem_foreign": "Das Formular konnte nicht angenommen werden, weil es verändert wurde "
        "oder nicht von dieser Seite stammt. Es wurde nichts geprüft oder gespeichert. Gehen Sie "
        "zurück zur Anwendung und stellen Sie die Verbindung erneut her.",
        "problem_unavailable": "Der Server kann die Anmeldung im Moment nicht abschließen. Warten "
        "Sie einen Moment und stellen Sie die Verbindung in der Anwendung erneut her.",
        "problem_setup": "Der Server ist nicht vollständig eingerichtet: Sein Webserver "
        "übermittelt Ihre Netzwerkadresse nicht. Bitte informieren Sie den Administrator. Ihr "
        "Passwort wurde nicht geprüft.",
        "detail": "Technische Angabe:",
        "receives": "Die Anwendung empfängt Antworten unter <strong>{host}</strong>.",
        "return": "Zurück zur Anwendung",
        "done_title": "Zurück zur Anwendung",
        "done": "Weiterleitung an {target}. Falls nichts geschieht, verwenden Sie den Link.",
        "continue": "Weiter",
    },
}

STYLE = """
:root{color-scheme:light dark;--page:#f3f4f6;--card:#ffffff;--text:#1c1f23;--muted:#50565e;
--line:#6b727b;--link:#0b57d0;--button:#0b57d0;--buttontext:#ffffff;--error:#b3261e;
--errorbg:#fdecea;--warn:#8a5a00;--warnbg:#fff4d6}
@media (prefers-color-scheme:dark){:root{--page:#15171a;--card:#1f2226;--text:#e8eaed;
--muted:#b4bac2;--line:#8b929b;--link:#8ab4f8;--button:#8ab4f8;--buttontext:#10243e;
--error:#f2b8b5;--errorbg:#3b1d1b;--warn:#e6c15c;--warnbg:#3a2f12}}
*{box-sizing:border-box}
body{margin:0;padding:1rem;background:var(--page);color:var(--text);
font:1rem/1.5 system-ui,sans-serif;overflow-wrap:anywhere}
main{max-width:34rem;margin:0 auto;padding:1.25rem;background:var(--card);border-radius:.5rem}
h1{margin:0 0 .75rem;font-size:1.5rem;line-height:1.25}
h2,legend{margin:0;padding:0;font-size:1.1rem;font-weight:600}
p{margin:.5rem 0}
a{color:var(--link)}
dl{margin:.5rem 0}
dt{color:var(--muted)}
dd{margin:0 0 .5rem}
dd strong{font-size:1.15rem}
fieldset{margin:1.25rem 0;padding:0;border:0;min-width:0}
.error,.warning{margin:1rem 0;padding:.75rem 1rem;border-left:.3rem solid}
.error{border-color:var(--error);background:var(--errorbg)}
.warning{border-color:var(--warn);background:var(--warnbg)}
.field{margin:1.25rem 0}
.field label,.choice label{font-weight:600}
.field input{display:block;width:100%;margin:.25rem 0;padding:.6rem;font:inherit;
color:var(--text);background:var(--card);border:1px solid var(--line);border-radius:.3rem}
.field input[aria-invalid]{border:2px solid var(--error)}
.help{margin:.25rem 0;color:var(--muted)}
.choice{display:flex;gap:.75rem;margin:.75rem 0}
.choice input{flex:none;width:1.25rem;height:1.25rem;margin:.15rem 0 0}
.choice p{margin:0}
.choice input[aria-invalid]:not(:focus-visible){outline:2px solid var(--error);outline-offset:1px}
button{width:100%;margin:.5rem 0 0;padding:.7rem;font:inherit;font-weight:600;cursor:pointer;
color:var(--link);background:transparent;border:1px solid var(--line);border-radius:.3rem}
button.main{color:var(--buttontext);background:var(--button);border-color:var(--button)}
:focus-visible{outline:3px solid var(--link);outline-offset:2px}
button:disabled{opacity:.7;cursor:progress}
"""

# Only a convenience: the server treats "send" as including "organise" and shares the check
# between two clicks anyway. "pageshow" also comes when the user goes back to the page.
# Nothing tells the page that the user stopped loading, so the button also returns by itself.
# It names what is ticked. Without the script it cannot, and then says only "Allow access".
# Its text must not change when a text field reports its change: that happens in the middle of
# a click on the button, and WebKit then drops the click.
_SCRIPT = """
const o=document.getElementById("organise"),s=document.getElementById("send");
const b=document.getElementById("allow"),f=document.getElementById("filters");
const name=()=>{b.textContent=b.dataset[s&&s.checked?"send":o&&o.checked?"organise":"read"]
+(f&&f.checked?b.dataset.filters:"")};
if(s){
s.addEventListener("change",()=>{if(s.checked)o.checked=true});
o.addEventListener("change",()=>{if(!o.checked)s.checked=false});
}
for(const each of [o,s,f])if(each)each.addEventListener("change",name);
let timer;
const ready=()=>{clearTimeout(timer);b.disabled=false;name()};
ready();
b.form.addEventListener("submit",()=>{
b.disabled=true;b.textContent=b.dataset.busy;timer=setTimeout(ready,60000)});
addEventListener("pageshow",ready);
"""

# Pages with a box for contacts follow it, too. The others keep their script.
_CONTACTS_SCRIPT = (
    _SCRIPT.replace('("filters");', '("filters"),c=document.getElementById("contacts");')
    .replace('.filters:"")', '.filters:"")\n+(c&&c.checked?b.dataset.contacts:"")')
    .replace("[o,s,f]", "[o,s,f,c]")
)


def _hash(text: str) -> str:
    return f"'sha256-{base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()}'"


_LANGUAGE = re.compile(r"\s*(en|de)(?:-[a-z0-9-]*)?\s*(?:;\s*q=([01](?:\.[0-9]{0,3})?)\s*)?", re.I)


def choose_language(request: Request) -> Language:
    """Return the language the browser prefers among ours, or English."""
    best: Language = "en"
    best_quality = 0.0
    for entry in request.headers.get("accept-language", "")[:1000].split(","):
        match = _LANGUAGE.fullmatch(entry)
        quality = float(match[2] or 1) if match else 0.0
        if match and quality > best_quality:
            best, best_quality = "de" if match[1].lower() == "de" else "en", quality
    return best


def _response(
    language: Language,
    title: str,
    body: str,
    status: int,
    *,
    form_action: str = "'none'",
    script: str = "",
    refresh: str = "",
) -> Response:
    policy = [
        "default-src 'none'",
        f"style-src {_hash(STYLE)}",
        *([f"script-src {_hash(script)}"] if script else []),
        f"form-action {form_action}",
        "frame-ancestors 'none'",
        "base-uri 'none'",
    ]
    html = (
        f'<!DOCTYPE html>\n<html lang="{language}">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"{refresh}<title>{title}</title>\n<style>{STYLE}</style>\n</head>\n"
        f"<body>\n<main>\n{body}</main>\n"
        f"{f'<script>{script}</script>' if script else ''}</body>\n</html>\n"
    )
    headers = {
        "Cache-Control": "no-store",
        "Content-Language": language,
        "Content-Security-Policy": "; ".join(policy),
        "Referrer-Policy": "no-referrer",
        "Vary": "Accept-Language",
        "X-Content-Type-Options": "nosniff",
    }
    return HTMLResponse(html, status, headers)


def problem_page(
    request: Request,
    problem: Problem,
    status: int,
    *,
    detail: str = "",
    host: str = "",
    url: str = "",
) -> Response:
    """Return a page without a form. If there is a url on host, the page links to it.

    detail is English, for the developer of the application.
    """
    language = choose_language(request)
    text = TEXTS[language]
    body = f"<h1>{text['problem_title']}</h1>\n<p>{text[f'problem_{problem.value}']}</p>\n"
    if detail:
        body += (
            f'<p class="help">{text["detail"]}</p>\n'
            f'<p class="help" lang="en">{escape(detail)}.</p>\n'
        )
    if url:
        body += (
            f"<p>{text['receives'].format(host=escape(host))}\n"
            f'<a href="{escape(url)}" rel="noreferrer">{text["return"]}</a></p>\n'
        )
    return _response(language, text["problem_title"], body, status)


def _target(text: dict[str, str], host: str, loopback: bool) -> str:
    """Return where the application receives answers, for display."""
    if loopback:
        return text["loopback"].format(host=escape(host))
    return f"<strong>{escape(host)}</strong>"


def _may(text: dict[str, str], grant: Grant) -> str:
    may = text[f"may_{grant.permission.name.lower()}"]
    if grant.filters:
        may += text["may_filters"]
    if grant.contacts:
        may += text["may_contacts"]
    return may


def return_page(
    request: Request, url: str, host: str, loopback: bool, grant: Grant | None = None
) -> Response:
    """Return a page that goes on to url, on host, by itself. grant: what was allowed.

    This is no redirect, because Chromium applies the form-action of the sign-in page to all
    redirects that follow the form, also to those of the application itself.
    """
    language = choose_language(request)
    text = TEXTS[language]
    allowed = ""
    if grant is not None:
        allowed = f"<p>{text['allowed'].format(may=_may(text, grant))}</p>\n"
    body = (
        f"<h1>{text['done_title']}</h1>\n{allowed}"
        f"<p>{text['done'].format(target=_target(text, host, loopback))}</p>\n"
        f'<p><a href="{escape(url)}" rel="noreferrer">{text["continue"]}</a></p>\n'
    )
    refresh = f'<meta http-equiv="refresh" content="0;url={escape(url)}">\n'
    return _response(language, text["done_title"], body, 200, refresh=refresh)


def _same_site(one: str, other: str) -> bool:
    """Whether the hosts are equal or one is a subdomain of the other.

    Whether two subdomains belong together cannot be known without a list of all suffixes.
    """
    one, other = f".{one.lower()}", f".{other.lower()}"
    return one.endswith(other) or other.endswith(one)


_NOT_ABOUT_FIELDS = ("temporary", "busy")


@dataclass(frozen=True, slots=True)
class SignInPage:
    """Everything the sign-in page shows. There is no place for a password."""

    action: str
    csrf: str
    client_name: str | None
    client_id_host: str | None
    redirect_host: str
    loopback: bool
    mail_hostname: str
    max_permission: Permission
    permission: Permission = Permission.ORGANISE
    mailbox: str = ""
    reason: Reason | Literal["busy"] | None = None
    allow_filters: bool = False
    filters: bool = False
    """Whether the box for filters is ticked."""
    allow_contacts: bool = False
    contacts: bool = False
    """Whether the box for contacts is ticked."""

    def response(self, request: Request) -> Response:
        if self.reason == "certificate":  # the user cannot do anything about it
            return replace(self, reason="temporary").response(request)
        language = choose_language(request)
        text = TEXTS[language]
        title = text["title"]
        buttons = {level: _may(text, Grant(level)) for level in Permission}
        labels = "".join(
            f' data-{level.name.lower()}="{text["allow_what"].format(may=may)}"'
            for level, may in buttons.items()
        )
        if self.allow_filters:
            labels += f' data-filters="{text["may_filters"]}"'
        if self.allow_contacts:
            labels += f' data-contacts="{text["may_contacts"]}"'
        body = "".join(
            [
                f"<h1>{title}</h1>\n",
                self._error(text),
                f"<p>{text['intro'].format(host=escape(self.mail_hostname))}</p>\n",
                self._client(text),
                f'<form method="post" action="{escape(self.action)}">\n{self._hidden()}',
                self._fields(text),
                self._permissions(text),
                f'<p class="help">{text["lasting"]}</p>\n',
                f'<button class="main" id="allow" data-busy="{text["checking"]}"{labels}>'
                f"{text['allow']}</button>\n</form>\n",
                # A form of its own, so that cancelling does not send the password.
                f'<form method="post" action="{escape(self.action)}">\n{self._hidden()}',
                f'<button name="cancel" value="1">{text["cancel"]}</button>\n</form>\n',
            ]
        )
        if self.reason:
            title = text["error_title"].format(title=title)
        return _response(
            language,
            title,
            body,
            # Log readers such as CrowdSec may count 403, so only for wrong passwords.
            {"bad_credentials": 403, "busy": 409}.get(self.reason or "", 200),
            form_action="'self'",
            script=_CONTACTS_SCRIPT if self.allow_contacts else _SCRIPT,
        )

    def _box_is_wrong(self) -> str | None:
        """Return the box to change, if the error is one of a tick, not of the app password."""
        if self.reason == "sieve_not_ticked" and self.allow_filters:
            return "filters"
        if self.reason == "contacts_unavailable" and self.allow_contacts:
            return "contacts"
        return None

    def _hidden(self) -> str:
        return f'<input type="hidden" name="csrf" value="{escape(self.csrf)}">\n'

    def _error(self, text: dict[str, str]) -> str:
        if self.reason is None:
            return ""
        help_key, link_key = f"{self.reason}_help", f"{self.reason}_link"
        if self.reason == "sieve_not_ticked" and not self.allow_filters:
            help_key += "_off"  # there is no box to tick
            link_key += "_off"
        elif self.filters and self.reason in ("smtp_not_allowed", "main_password"):
            help_key += "_filters"
        help_text = text[help_key]
        # These say what an app password must allow.
        if self.contacts and self.reason in (
            "smtp_not_allowed",
            "main_password",
            "sieve_not_ticked",
            "sieve_not_allowed",
        ):
            help_text += f" {text['password_help_contacts']}"
        link = ""
        if self.reason not in _NOT_ABOUT_FIELDS:
            field = "mailbox" if self.reason == "bad_credentials" else "password"
            field = self._box_is_wrong() or field
            link = f'<p><a href="#{field}">{text[link_key]}</a></p>\n'
        return (
            '<div class="error" id="error" role="alert" tabindex="-1" autofocus>\n'
            f"<h2>{text[self.reason]}</h2>\n<p>{help_text}</p>\n{link}</div>\n"
        )

    def _client(self, text: dict[str, str]) -> str:
        name = text["no_name"]
        if self.client_name is not None:
            name = f"<bdi>{escape(self.client_name)}</bdi> ({text['name_note']})"
        target = _target(text, self.redirect_host, self.loopback)
        rows = [(text["name"], name)]
        if self.client_id_host is not None:
            rows.append((text["publisher"], escape(self.client_id_host)))
        rows.append((text["target"], target))
        listed = "".join(f"<dt>{term}</dt>\n<dd>{value}</dd>\n" for term, value in rows)
        warning = text["warning"]
        if self.client_id_host:
            hosts = {
                "publisher": escape(self.client_id_host),
                "target": escape(self.redirect_host),
            }
            warning = text["warning_published"].format(**hosts)
            if not self.loopback and not _same_site(self.client_id_host, self.redirect_host):
                warning = f"{text['warning_elsewhere'].format(**hosts)} {warning}"
        warning = f'<p class="warning">{warning}</p>\n'
        return f"<h2>{text['who']}</h2>\n<dl>\n{listed}</dl>\n{warning}"

    def _fields(self, text: dict[str, str]) -> str:
        wrong = ' aria-invalid="true"'
        mailbox_state = password_state = ""
        described = "password-help"
        if self.reason == "bad_credentials":
            mailbox_state = f'{wrong} aria-describedby="error"'
        if self.reason not in (None, *_NOT_ABOUT_FIELDS) and not self._box_is_wrong():
            password_state = wrong
            described = "error password-help"
        password_help = "password_help"
        if self.max_permission >= Permission.SEND:
            password_help += "_send"
        if self.allow_filters:
            password_help += "_filters"
        help_text = text[password_help]
        if self.allow_contacts:
            help_text += f" {text['password_help_contacts']}"
        return (
            f'<div class="field">\n<label for="mailbox">{text["mailbox"]}</label>\n'
            '<input type="email" id="mailbox" name="mailbox" required maxlength="254" '
            'autocomplete="username" autocapitalize="none" spellcheck="false" '
            f'value="{escape(self.mailbox)}"{mailbox_state}>\n</div>\n'
            f'<div class="field">\n<label for="password">{text["password"]}</label>\n'
            '<input type="password" id="password" name="password" required autocomplete="off" '
            f'aria-describedby="{described}"{password_state}>\n'
            f'<p class="help" id="password-help">'
            f"{help_text}</p>\n"
            f'<p><a href="https://{escape(self.mail_hostname)}/user#AppPasswds" target="_blank" '
            f'rel="noopener noreferrer">{text["password_link"]}</a></p>\n</div>\n'
        )

    def _permissions(self, text: dict[str, str]) -> str:
        choices = ""
        for level in Permission:
            if level > self.max_permission:
                break
            name = level.name.lower()
            if level is Permission.READ:
                state = " checked disabled"
            else:
                state = f' name="permission" value="{name}"'
                state += " checked" if level <= self.permission else ""
            choices += self._choice(text, name, state)
        for name, offered, ticked in (
            ("filters", self.allow_filters, self.filters),
            ("contacts", self.allow_contacts, self.contacts),
        ):
            if not offered:
                continue
            state = f' name="permission" value="{name}"' + (" checked" if ticked else "")
            if self._box_is_wrong() == name:
                choices += self._choice(text, name, f'{state} aria-invalid="true"', "error ")
            else:
                choices += self._choice(text, name, state)
        return f"<fieldset>\n<legend>{text['permissions']}</legend>\n{choices}</fieldset>\n"

    def _choice(self, text: dict[str, str], name: str, state: str, error: str = "") -> str:
        help_key = f"{name}_help"
        if name == "filters" and self.max_permission >= Permission.SEND:
            help_key += "_send"  # there is a box "Send"
        return (
            f'<div class="choice">\n<input type="checkbox" id="{name}"{state} '
            f'aria-describedby="{error}{name}-help">\n'
            f'<div><label for="{name}">{text[name]}</label>\n'
            f'<p class="help" id="{name}-help">{text[help_key]}</p></div>\n</div>\n'
        )
