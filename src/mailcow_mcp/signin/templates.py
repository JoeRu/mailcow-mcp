"""The pages that users see: sign-in and errors, in English and German.

All values are escaped here. The pages load nothing and work without JavaScript.
"""

import base64
import hashlib
import re
from dataclasses import dataclass, field, replace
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
        "main_password_note": "A main password cannot be recognised in every case.",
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
        "password_help_calendar": "For “Read calendars”, also select DAV.",
        "calendar_unused": " This add-on does not use it.",
        "password_link": "Open app passwords in mailcow (new tab)",
        "permissions": "What the application may do",
        "group_mail": "Mail",
        "group_filters": "Filters",
        "group_contacts": "Contacts",
        "group_calendar": "Calendar",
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
        "forward": "Filters may forward mail to others",
        "forward_help": "Only to the addresses listed here. <strong>Forwarded mail leaves your "
        "mailbox, also after the access has ended.</strong>",
        "forward_to": "Forward only to these addresses (one per line, or separated by commas)",
        "delete": "Filters may delete or reject mail",
        "delete_help": "<strong>Mail that a filter discards or rejects may be lost for good, also "
        "after the access has ended.</strong>",
        "shared": "Move mail into and out of shared folders",
        "shared_help": "Others who can open such a folder can read what is moved there, and mail "
        "that is moved out of it is gone for them.",
        # Replaces the first with the second in the help for filters if a box below allows more.
        "filters_never": "They cannot forward, reject or delete mail.",
        "filters_unless": "They cannot forward, reject or delete mail unless you allow it below.",
        "filters_webmail": "Filters made by the application come before those of the webmail. "
        "Yours can be taken over.",
        "contacts": "Read contacts",
        "contacts_help": "The application can search your address books and the address list of "
        "your domain. What it finds goes to its provider. This needs an app password that also "
        "allows DAV. <strong>DAV also opens your calendar.</strong> This add-on does not use it.",
        "write": "Write contacts",
        "write_help": "The application can create contacts and change their details in your own "
        "address books, and add e-mail addresses. It cannot touch your domain's address list or "
        "books shared by others. What you tick below also lets it change or remove an existing "
        "e-mail address, or delete a contact — a changed address can send your later mail "
        "elsewhere, so the application should show you every change before it makes it.",
        "write_address": "Change or remove an existing e-mail address",
        "write_address_help": "<strong>A changed address can send your later mail "
        "elsewhere.</strong> Without this tick, existing addresses stay as they are, and new ones "
        "can still be added.",
        "write_delete": "Delete a contact",
        "write_delete_help": "<strong>A deleted contact may be lost for good.</strong>",
        "calendar": "Read calendars",
        "calendar_help": "The application can read your calendars and those shared with you. "
        "What it reads goes to its provider. This needs an app password that also allows DAV.",
        "calendar_write": "Create, change and delete appointments",
        "calendar_write_help": "The application can create, change and delete appointments in "
        "your own calendars.",
        "calendar_shared": "Write into calendars that belong to others",
        "calendar_shared_help": "<strong>Others see what is written there, and what is changed "
        "or deleted there is changed for them.</strong>",
        "calendar_invite": "Invite people to appointments",
        "calendar_invite_help": "<strong>The server sends mail to the people invited, in your "
        "name.</strong> Needs “Send”.",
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
        "may_write": ", write contacts",
        "may_write_address": ", change or remove an existing e-mail address",
        "may_write_delete": ", delete contacts",
        "may_calendar": ", read calendars",
        "may_calendar_write": ", create, change and delete appointments",
        "may_calendar_shared": ", write into calendars of others",
        "may_calendar_invite": ", invite people",
        "may_shared": ", use shared folders",
        "may_forward": ", forward mail by filters",
        "may_delete": ", delete mail by filters",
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
        # If Sieve is disabled for a mailbox, its main password looks like this, too.
        "pop3_main_password": "This password also allows POP3",
        "pop3_main_password_help": "If this is the main password of your mailbox, do not use it "
        "here. Create an app password in mailcow instead. POP3 is another way to fetch mail, "
        "which this application does not need. Nothing was stored. The app password must not "
        "allow POP3: under “Allowed protocols”, select only IMAP, plus SMTP for sending. If the "
        "application may manage your filters, tick “Manage filters” and select Sieve, too.",
        "pop3_main_password_help_off": "If this is the main password of your mailbox, do not use "
        "it here. Create an app password in mailcow instead. POP3 is another way to fetch mail, "
        "which this application does not need. Nothing was stored. The app password must not "
        "allow POP3: under “Allowed protocols”, select only IMAP, plus SMTP for sending.",
        "pop3_main_password_link": "Enter another app password",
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
        "dav_not_allowed_help_calendar": "“Read contacts” and “Read calendars” need it. Nothing "
        "was stored. In mailcow, select DAV under “Allowed protocols” of the app password, or "
        "remove the ticks at these boxes.",
        "contacts_unavailable_calendar": "No calendars or contacts for this mailbox",
        "contacts_unavailable_help_calendar": "This mail server offers no calendars or contacts "
        "for your mailbox. Nothing was stored. Remove the ticks at “Read calendars” and “Read "
        "contacts” and sign in again. Mail works without them.",
        "contacts_unavailable_link_calendar": "Go to “Read calendars”",
        "forward_target": "A destination address is missing or not valid",
        "forward_target_help": "“Filters may forward mail to others” needs at least one address, "
        "and each one must be a plain address like name@example.org, without a name, spaces, "
        "quotation marks or letters such as ü (write such a domain in punycode, xn--). Nothing "
        "was checked or stored. Correct the addresses or remove the tick, and enter your app "
        "password again.",
        "forward_target_link": "Go to “Filters may forward mail to others”",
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
        "main_password_note": "Ein Hauptpasswort lässt sich nicht in jedem Fall erkennen.",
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
        "password_help_calendar": "Für „Kalender lesen“ wählen Sie auch DAV.",
        "calendar_unused": " Dieses Add-on nutzt ihn nicht.",
        "password_link": "App-Passwörter in mailcow öffnen (neuer Tab)",
        "permissions": "Was die Anwendung darf",
        "group_mail": "E-Mail",
        "group_filters": "Filter",
        "group_contacts": "Kontakte",
        "group_calendar": "Kalender",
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
        "forward": "Filter dürfen E-Mails an andere weiterleiten",
        "forward_help": "Nur an die hier genannten Adressen. <strong>Weitergeleitete E-Mails "
        "verlassen Ihr Postfach, auch nach dem Ende des Zugriffs.</strong>",
        "forward_to": "Nur an diese Adressen weiterleiten (eine pro Zeile oder durch Kommas "
        "getrennt)",
        "delete": "Filter dürfen E-Mails löschen oder abweisen",
        "delete_help": "<strong>E-Mails, die ein Filter verwirft oder abweist, können endgültig "
        "verloren sein, auch nach dem Ende des Zugriffs.</strong>",
        "shared": "E-Mails in geteilte Ordner und aus ihnen verschieben",
        "shared_help": "Andere, die einen solchen Ordner öffnen können, können lesen, was dorthin "
        "verschoben wird, und was daraus verschoben wird, fehlt ihnen.",
        "filters_never": "Die Filter können keine E-Mails weiterleiten, abweisen oder löschen.",
        "filters_webmail": "Von der Anwendung angelegte Filter werden vor denen des Webmails "
        "ausgeführt. Ihre eigenen können übernommen werden.",
        "filters_unless": "Ohne eine Erlaubnis darunter können die Filter keine E-Mails "
        "weiterleiten, abweisen oder löschen.",
        "contacts": "Kontakte lesen",
        "contacts_help": "Die Anwendung kann Ihre Adressbücher und die Adressliste Ihrer Domain "
        "durchsuchen. Was sie findet, geht an ihren Anbieter. Dafür muss das App-Passwort auch "
        "DAV erlauben. <strong>DAV öffnet auch Ihren Kalender.</strong> Dieses Add-on nutzt ihn "
        "nicht.",
        "write": "Kontakte anlegen und ändern",
        "write_help": "Die Anwendung kann in Ihren eigenen Adressbüchern Kontakte anlegen, ihre "
        "Angaben ändern und E-Mail-Adressen hinzufügen. Die Adressliste Ihrer Domain und "
        "Adressbücher, die andere geteilt haben, kann sie nicht ändern. Mit den Häkchen darunter "
        "darf sie auch eine vorhandene E-Mail-Adresse ändern oder entfernen oder einen Kontakt "
        "löschen. Eine geänderte Adresse kann Ihre späteren E-Mails an andere leiten, deshalb "
        "sollte die Anwendung Ihnen jede Änderung zeigen, bevor sie sie vornimmt.",
        "write_address": "Eine vorhandene E-Mail-Adresse ändern oder entfernen",
        "write_address_help": "<strong>Eine geänderte Adresse kann Ihre späteren E-Mails an "
        "andere leiten.</strong> Ohne dieses Häkchen bleiben vorhandene Adressen, wie sie sind; "
        "neue können trotzdem hinzugefügt werden.",
        "write_delete": "Einen Kontakt löschen",
        "write_delete_help": "<strong>Ein gelöschter Kontakt kann endgültig verloren "
        "sein.</strong>",
        "calendar": "Kalender lesen",
        "calendar_help": "Die Anwendung kann Ihre Kalender und die mit Ihnen geteilten lesen. "
        "Was sie liest, geht an ihren Anbieter. Dafür muss das App-Passwort auch DAV erlauben.",
        "calendar_write": "Termine anlegen, ändern und löschen",
        "calendar_write_help": "Die Anwendung kann in Ihren eigenen Kalendern Termine anlegen, "
        "ändern und löschen.",
        "calendar_shared": "In Kalender schreiben, die anderen gehören",
        "calendar_shared_help": "<strong>Andere sehen, was dort eingetragen wird, und was dort "
        "geändert oder gelöscht wird, ist auch für sie geändert.</strong>",
        "calendar_invite": "Personen zu Terminen einladen",
        "calendar_invite_help": "<strong>Der Server sendet in Ihrem Namen E-Mails an die "
        "Eingeladenen.</strong> Benötigt „Senden“.",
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
        "may_write": ", Kontakte anlegen und ändern",
        "may_write_address": ", eine vorhandene E-Mail-Adresse ändern oder entfernen",
        "may_write_delete": ", Kontakte löschen",
        "may_calendar": ", Kalender lesen",
        "may_calendar_write": ", Termine anlegen, ändern und löschen",
        "may_calendar_shared": ", in Kalender anderer schreiben",
        "may_calendar_invite": ", Personen einladen",
        "may_shared": ", geteilte Ordner nutzen",
        "may_forward": ", E-Mails per Filter weiterleiten",
        "may_delete": ", E-Mails per Filter löschen",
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
        "pop3_main_password": "Dieses Passwort erlaubt auch POP3",
        "pop3_main_password_help": "Wenn dies das Hauptpasswort Ihres Postfachs ist, verwenden "
        "Sie es hier nicht. Erstellen Sie stattdessen in mailcow ein App-Passwort. POP3 ist ein "
        "weiterer Weg, E-Mails abzurufen, den diese Anwendung nicht braucht. Es wurde nichts "
        "gespeichert. Das App-Passwort darf POP3 nicht erlauben: Wählen Sie bei „Zugelassene "
        "Protokolle“ nur IMAP und zum Senden zusätzlich SMTP. Wenn die Anwendung Ihre Filter "
        "verwalten darf, kreuzen Sie „Filter verwalten“ an und wählen Sie zusätzlich Sieve.",
        "pop3_main_password_help_off": "Wenn dies das Hauptpasswort Ihres Postfachs ist, "
        "verwenden Sie es hier nicht. Erstellen Sie stattdessen in mailcow ein App-Passwort. "
        "POP3 ist ein weiterer Weg, E-Mails abzurufen, den diese Anwendung nicht braucht. Es "
        "wurde nichts gespeichert. Das App-Passwort darf POP3 nicht erlauben: Wählen Sie bei "
        "„Zugelassene Protokolle“ nur IMAP und zum Senden zusätzlich SMTP.",
        "pop3_main_password_link": "Anderes App-Passwort eingeben",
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
        "dav_not_allowed_help_calendar": "„Kontakte lesen“ und „Kalender lesen“ benötigen es. Es "
        "wurde nichts gespeichert. Wählen Sie in mailcow unter „Zugelassene Protokolle“ des "
        "App-Passworts DAV, oder entfernen Sie die Häkchen bei diesen Feldern.",
        "contacts_unavailable_calendar": "Keine Kalender oder Kontakte für dieses Postfach",
        "contacts_unavailable_help_calendar": "Dieser Mailserver bietet für Ihr Postfach keine "
        "Kalender oder Kontakte. Es wurde nichts gespeichert. Entfernen Sie die Häkchen bei "
        "„Kalender lesen“ und „Kontakte lesen“ und melden Sie sich erneut an. E-Mail "
        "funktioniert ohne.",
        "contacts_unavailable_link_calendar": "Zu „Kalender lesen“",
        "forward_target": "Eine Zieladresse fehlt oder ist ungültig",
        "forward_target_help": "„Filter dürfen E-Mails an andere weiterleiten“ benötigt "
        "mindestens eine Adresse, und jede muss eine einfache Adresse wie name@example.org sein, "
        "ohne Namen, Leerzeichen, Anführungszeichen oder Buchstaben wie ü (schreiben Sie eine "
        "solche Domain in Punycode, xn--). Es wurde nichts geprüft oder gespeichert. Korrigieren "
        "Sie die Adressen oder entfernen Sie das Häkchen, und geben Sie Ihr App-Passwort erneut "
        "ein.",
        "forward_target_link": "Zu „Filter dürfen E-Mails an andere weiterleiten“",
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
.group h3{margin:1.25rem 0 0;padding-bottom:.25rem;border-bottom:1px solid var(--line);
font-size:1rem}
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

# Only pages with indented boxes get this: those for critical rights, and those below writing
# contacts. The list of addresses is hidden while the box for forwarding is not ticked.
# A browser that does not know :has shows it always.
_CRITICAL_STYLE = (
    STYLE
    + """.choice.sub{margin-left:2rem}
.targets label{display:block;font-weight:400}
.targets textarea{display:block;width:100%;margin:.25rem 0;padding:.6rem;font:inherit;
color:var(--text);background:var(--card);border:1px solid var(--line);border-radius:.3rem}
.targets textarea[aria-invalid]{border:2px solid var(--error)}
.choice:has(>#forward:not(:checked)) .targets{display:none}
"""
)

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


def _with_critical(script: str) -> str:
    """Let the script follow the boxes for critical rights, too. A tick there also ticks the box
    above, and without that one it goes."""
    declare = (
        'const w=document.getElementById("forward"),d=document.getElementById("delete"),'
        'h=document.getElementById("shared");\n'
    )
    parents = """for(const [child,parent] of [[w,f],[d,f],[h,o]])if(child&&parent){
child.addEventListener("change",()=>{if(child.checked)parent.checked=true});
parent.addEventListener("change",()=>{if(!parent.checked)child.checked=false});
}
"""
    filters = '+(f&&f.checked?b.dataset.filters:"")'
    ticked = (
        f'+(h&&h.checked?b.dataset.shared:""){filters}'
        '\n+(w&&w.checked?b.dataset.forward:"")+(d&&d.checked?b.dataset.delete:"")'
    )
    return (
        script.replace("const name=()", f"{declare}const name=()")
        .replace(filters, ticked)
        .replace("for(const each of", f"{parents}for(const each of")
        .replace("[o,s,f", "[o,s,f,w,d,h")
    )


def _with_write(script: str) -> str:
    """Let the script follow the boxes for writing contacts, as it does those for critical
    rights: writing needs reading, and the two boxes below it need both."""
    declare = (
        'const v=document.getElementById("write"),a=document.getElementById("write_address"),'
        'r=document.getElementById("write_delete");\n'
    )
    parents = """for(const [child,parent] of [[v,c],[a,v],[a,c],[r,v],[r,c]])if(child&&parent){
child.addEventListener("change",()=>{if(child.checked)parent.checked=true});
parent.addEventListener("change",()=>{if(!parent.checked)child.checked=false});
}
"""
    contacts = '+(c&&c.checked?b.dataset.contacts:"")'
    written = (
        '\n+(v&&v.checked?b.dataset.write:"")'
        '\n+(a&&a.checked?b.dataset.write_address:"")+(r&&r.checked?b.dataset.write_delete:"")'
    )
    return (
        script.replace("const name=()", f"{declare}const name=()")
        .replace(contacts, f"{contacts}{written}")
        .replace(",c]", ",c,v,a,r]")  # before the pairs come, which end like this, too
        .replace("for(const each of", f"{parents}for(const each of")
    )


def _with_calendar(script: str, offered: tuple[str, ...]) -> str:
    """Let the script follow the boxes for calendars. A tick also ticks what it needs, which for
    inviting includes "Send"."""
    names = {
        "calendar": "k",
        "calendar_write": "kw",
        "calendar_shared": "ks",
        "calendar_invite": "ki",
    }
    declare = "".join(
        f'const {names[name]}=document.getElementById("{name}");\n' for name in offered
    )
    needs = {
        "calendar_write": ("k",),
        "calendar_shared": ("kw", "k"),
        "calendar_invite": ("kw", "k", "s", "o"),
    }
    pairs = ",".join(
        f"[{names[child]},{parent}]" for child in offered for parent in needs.get(child, ())
    )
    listeners = f"""for(const [child,parent] of [{pairs}])if(child&&parent){{
child.addEventListener("change",()=>{{if(child.checked)parent.checked=true}});
parent.addEventListener("change",()=>{{if(!parent.checked)child.checked=false}});
}}
for(const x of [{",".join(names[name] for name in offered)}])x.addEventListener("change",name);
"""
    ticked = "".join(f'\n+({names[name]}.checked?b.dataset.{name}:"")' for name in offered)
    return (
        script.replace("const name=()", f"{declare}const name=()")
        .replace('")};\nif(s){', f'"){ticked}}};\nif(s){{')
        .replace("let timer;", f"{listeners}let timer;")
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
    style: str = STYLE,
) -> Response:
    policy = [
        "default-src 'none'",
        f"style-src {_hash(style)}",
        *([f"script-src {_hash(script)}"] if script else []),
        f"form-action {form_action}",
        "frame-ancestors 'none'",
        "base-uri 'none'",
    ]
    html = (
        f'<!DOCTYPE html>\n<html lang="{language}">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"{refresh}<title>{title}</title>\n<style>{style}</style>\n</head>\n"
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
    if grant.shared:
        may += text["may_shared"]
    if grant.filters:
        may += text["may_filters"]
    if grant.forward:
        may += text["may_forward"]
    if grant.delete:
        may += text["may_delete"]
    if grant.contacts:
        may += text["may_contacts"]
    if grant.write:
        may += text["may_write"]
    if grant.write_address:
        may += text["may_write_address"]
    if grant.write_delete:
        may += text["may_write_delete"]
    if grant.calendar != "no":
        may += text["may_calendar"]
    if grant.calendar == "write":
        may += text["may_calendar_write"]
    if grant.calendar_shared:
        may += text["may_calendar_shared"]
    if grant.calendar_invite:
        may += text["may_calendar_invite"]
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
    reason: Reason | Literal["busy", "forward_target"] | None = None
    allow_filters: bool = False
    filters: bool = False
    """Whether the box for filters is ticked."""
    allow_contacts: bool = False
    contacts: bool = False
    """Whether the box for contacts is ticked."""
    allow_write: bool = False
    write: bool = False
    """Whether the box for writing contacts is ticked."""
    allow_write_address: bool = False
    write_address: bool = False
    allow_write_delete: bool = False
    write_delete: bool = False
    allow_calendar: bool = False
    calendar: bool = False
    """Whether the box for calendars is ticked."""
    allow_calendar_write: bool = False
    calendar_write: bool = False
    allow_calendar_shared: bool = False
    calendar_shared: bool = False
    allow_calendar_invite: bool = False
    calendar_invite: bool = False
    allow_forward: bool = False
    forward: bool = False
    forward_to: str = field(default="", repr=False)
    """The addresses as entered. Only shown again in the field for them."""
    allow_delete: bool = False
    delete: bool = False
    allow_shared: bool = False
    shared: bool = False

    def _offered(self) -> tuple[str, ...]:
        """Return the boxes for critical rights that the page has."""
        offered = (
            ("shared", self.allow_shared and self.max_permission >= Permission.ORGANISE),
            ("forward", self.allow_forward and self.allow_filters),
            ("delete", self.allow_delete and self.allow_filters),
        )
        return tuple(name for name, is_offered in offered if is_offered)

    def _offered_writes(self) -> tuple[str, ...]:
        """Return the boxes for writing contacts that the page has."""
        if not (self.allow_contacts and self.allow_write):
            return ()
        below = (
            ("write_address", self.allow_write_address),
            ("write_delete", self.allow_write_delete),
        )
        return ("write", *(name for name, is_offered in below if is_offered))

    def _offered_calendar(self) -> tuple[str, ...]:
        """Return the boxes for calendars that the page has."""
        if not self.allow_calendar:
            return ()
        if not self.allow_calendar_write:
            return ("calendar",)
        below = (
            ("calendar_shared", self.allow_calendar_shared),
            (
                "calendar_invite",
                self.allow_calendar_invite and self.max_permission >= Permission.SEND,
            ),
        )
        return ("calendar", "calendar_write", *(name for name, offered in below if offered))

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
        writes = self._offered_writes()
        labels += "".join(f' data-{name}="{text[f"may_{name}"]}"' for name in writes)
        critical = self._offered()
        labels += "".join(f' data-{name}="{text[f"may_{name}"]}"' for name in critical)
        calendar = self._offered_calendar()
        labels += "".join(f' data-{name}="{text[f"may_{name}"]}"' for name in calendar)
        script = _CONTACTS_SCRIPT if self.allow_contacts else _SCRIPT
        if critical:
            script = _with_critical(script)
        if writes:
            script = _with_write(script)
        if calendar:
            script = _with_calendar(script, calendar)
        indented = bool(critical) or len(writes) > 1 or len(calendar) > 2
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
            script=script,
            style=_CRITICAL_STYLE if indented else STYLE,
        )

    def _box_is_wrong(self) -> str | None:
        """Return the box to change, if the error is one of a tick, not of the app password."""
        if self.reason == "sieve_not_ticked" and self.allow_filters:
            return "filters"
        if self.reason == "contacts_unavailable":
            if self.calendar and self.allow_calendar:
                return "calendar"
            if self.allow_contacts:
                return "contacts"
        if self.reason == "forward_target" and "forward" in self._offered():
            return "forward"
        return None

    def _hidden(self) -> str:
        return f'<input type="hidden" name="csrf" value="{escape(self.csrf)}">\n'

    def _error(self, text: dict[str, str]) -> str:
        if self.reason is None:
            return ""
        help_key, link_key = f"{self.reason}_help", f"{self.reason}_link"
        if self.reason in ("sieve_not_ticked", "pop3_main_password") and not self.allow_filters:
            help_key += "_off"  # there is no box to tick
            if self.reason == "sieve_not_ticked":
                link_key += "_off"
        elif self.filters and self.reason in ("smtp_not_allowed", "main_password"):
            help_key += "_filters"
        title_key: str = self.reason
        # Both boxes use DAV, so these texts must name the one for calendars, too.
        if self.calendar and self.reason in ("dav_not_allowed", "contacts_unavailable"):
            help_key += "_calendar"
            if self.reason == "contacts_unavailable":
                title_key, link_key = f"{title_key}_calendar", f"{link_key}_calendar"
        help_text = text[help_key]
        # These say what an app password must allow.
        if self.contacts and self.reason in (
            "smtp_not_allowed",
            "main_password",
            "pop3_main_password",
            "sieve_not_ticked",
            "sieve_not_allowed",
        ):
            help_text += f" {text['password_help_contacts']}"
        if self.calendar and self.reason in (
            "smtp_not_allowed",
            "main_password",
            "pop3_main_password",
            "sieve_not_ticked",
            "sieve_not_allowed",
        ):
            help_text += f" {text['password_help_calendar']}"
        link = ""
        if self.reason not in _NOT_ABOUT_FIELDS:
            field = "mailbox" if self.reason == "bad_credentials" else "password"
            field = self._box_is_wrong() or field
            link = f'<p><a href="#{field}">{text[link_key]}</a></p>\n'
        return (
            '<div class="error" id="error" role="alert" tabindex="-1" autofocus>\n'
            f"<h2>{text[title_key]}</h2>\n<p>{help_text}</p>\n{link}</div>\n"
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
        help_text = f"{text['main_password_note']} {text[password_help]}"
        if self.allow_contacts:
            help_text += f" {text['password_help_contacts']}"
        if self.allow_calendar:
            help_text += f" {text['password_help_calendar']}"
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
        """Return the boxes, grouped by what they are about."""
        groups = (
            ("mail", self._mail(text)),
            ("filters", self._filters(text)),
            ("contacts", self._contacts(text)),
            ("calendar", self._calendars(text)),
        )
        choices = "".join(
            f'<div class="group" role="group" aria-labelledby="group-{name}">\n'
            f'<h3 id="group-{name}">{text[f"group_{name}"]}</h3>\n{boxes}</div>\n'
            for name, boxes in groups
            if boxes
        )
        return f"<fieldset>\n<legend>{text['permissions']}</legend>\n{choices}</fieldset>\n"

    def _mail(self, text: dict[str, str]) -> str:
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
            if level is Permission.ORGANISE:
                choices += self._critical(text, "shared", self.shared)
        return choices

    def _filters(self, text: dict[str, str]) -> str:
        if not self.allow_filters:
            return ""
        return (
            self._opening(text, "filters", self.filters)
            + self._critical(text, "forward", self.forward)
            + self._critical(text, "delete", self.delete)
        )

    def _contacts(self, text: dict[str, str]) -> str:
        if not self.allow_contacts:
            return ""
        return self._opening(text, "contacts", self.contacts) + self._writes(text)

    def _opening(self, text: dict[str, str], name: str, ticked: bool) -> str:
        """Return the box of a right that the sign-in may find the app password not to allow."""
        state = f' name="permission" value="{name}"' + (" checked" if ticked else "")
        if self._box_is_wrong() == name:
            return self._choice(text, name, f'{state} aria-invalid="true"', "error ")
        return self._choice(text, name, state)

    def _critical(self, text: dict[str, str], name: str, ticked: bool) -> str:
        """Return the box for a critical right below the one it needs, or nothing."""
        if name not in self._offered():
            return ""
        state = f' name="permission" value="{name}"' + (" checked" if ticked else "")
        wrong = self._box_is_wrong() == name
        if wrong:
            state += ' aria-invalid="true"'
        below = self._targets(text, wrong) if name == "forward" else ""
        return self._choice(text, name, state, "error " if wrong else "", below, "choice sub")

    def _writes(self, text: dict[str, str]) -> str:
        """Return the boxes for writing contacts, below the box for reading them."""
        ticked = {
            "write": self.write,
            "write_address": self.write_address,
            "write_delete": self.write_delete,
        }
        choices = ""
        for name in self._offered_writes():
            state = f' name="permission" value="{name}"' + (" checked" if ticked[name] else "")
            kind = "choice" if name == "write" else "choice sub"
            choices += self._choice(text, name, state, kind=kind)
        return choices

    def _calendars(self, text: dict[str, str]) -> str:
        ticked = {
            "calendar": self.calendar,
            "calendar_write": self.calendar_write,
            "calendar_shared": self.calendar_shared,
            "calendar_invite": self.calendar_invite,
        }
        choices = ""
        for name in self._offered_calendar():
            state = f' name="permission" value="{name}"' + (" checked" if ticked[name] else "")
            error = ""
            if self._box_is_wrong() == name:
                state, error = f'{state} aria-invalid="true"', "error "
            kind = "choice sub" if name in ("calendar_shared", "calendar_invite") else "choice"
            choices += self._choice(text, name, state, error, kind=kind)
        return choices

    def _targets(self, text: dict[str, str], wrong: bool) -> str:
        state = ' aria-invalid="true" aria-describedby="error"' if wrong else ""
        # A browser drops the first line break, so one of its own keeps those of the user.
        return (
            f'<div class="targets">\n<label for="forward_to">{text["forward_to"]}</label>\n'
            '<textarea id="forward_to" name="forward_to" rows="3" autocomplete="off" '
            f'autocapitalize="none" spellcheck="false"{state}>\n'
            f"{escape(self.forward_to)}</textarea>\n</div>\n"
        )

    def _choice(
        self,
        text: dict[str, str],
        name: str,
        state: str,
        error: str = "",
        below: str = "",
        kind: str = "choice",
    ) -> str:
        help_key = f"{name}_help"
        if name == "filters" and self.max_permission >= Permission.SEND:
            help_key += "_send"  # there is a box "Send"
        help_text = text[help_key]
        if name == "filters" and {"forward", "delete"} & set(self._offered()):
            help_text = help_text.replace(text["filters_never"], text["filters_unless"])
        if name == "filters":
            help_text += " " + text["filters_webmail"]
        if name == "contacts" and self._offered_calendar():
            help_text = help_text.replace(text["calendar_unused"], "")
        return (
            f'<div class="{kind}">\n<input type="checkbox" id="{name}"{state} '
            f'aria-describedby="{error}{name}-help">\n'
            f'<div><label for="{name}">{text[name]}</label>\n'
            f'<p class="help" id="{name}-help">{help_text}</p>{below}</div>\n</div>\n'
        )
