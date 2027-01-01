"""Errors of the mail layer.

Every message is fixed text written here. Server responses, folder names,
addresses and search terms never go into one.
"""


class MailError(Exception):
    """A mail operation failed. `user_message` is safe to show."""

    default = "The mail server refused the request."

    def __init__(self, user_message: str | None = None) -> None:
        self.user_message = user_message or self.default
        super().__init__(self.user_message)


class InvalidInput(MailError):
    """The caller asked for something impossible."""

    default = "The request is not valid."


class CredentialsRejected(MailError):
    """The server said that the password is wrong. This ends a connection."""

    default = "The mail server rejected the password."


class TemporaryFailure(MailError):
    """Nothing is known about the password or the mail; trying again may help."""

    default = "The mail server is not available at the moment. Try again later."


class SharedFolder(InvalidInput):
    """The folder is not one of the user's own."""

    default = (
        "The target folder is shared or belongs to another person, who would get the messages. "
        "Messages can be moved only to the user's own folders."
    )


class FolderExists(InvalidInput):
    default = "A folder with this name exists already. Nothing was changed."


class ScriptExists(InvalidInput):
    default = "A filter script with this name exists already. Nothing was changed."


class SieveNotAllowed(MailError):
    """The login to ManageSieve was clearly refused."""

    default = "The mail server does not allow this password to manage filters."


class ContactsNotAllowed(MailError):
    """The login to DAV was refused. This does not say whether the password is wrong or only
    lacks DAV."""

    default = "The mail server does not allow this password to read contacts."


class ContactsUnavailable(MailError):
    default = "This mail server offers no contacts for this mailbox. Mail is not affected."


class CalendarNotAllowed(MailError):
    """The login to DAV was refused, as ContactsNotAllowed."""

    default = "The mail server does not allow this password to read calendars."


class CalendarUnavailable(MailError):
    default = "This mail server offers no calendar for this mailbox. Mail is not affected."


class ChangedMeanwhile(MailError):
    """The appointment is not the one that was read, or there is one of this name already."""

    default = (
        "The appointment changed since it was read. Nothing was written. Read it again before "
        "trying again."
    )


class ScopeNeeded(MailError):
    """The appointment is a series, and it is not said what of it is meant."""

    default = (
        "This is a series. Ask the user whether only one time of it or the whole series is meant, "
        "then give 'scope': 'this' together with 'occurrence', or 'all'. Nothing was changed."
    )


class SeriesHasExceptions(MailError):
    """The times of a series would change, and its exceptions would no longer fit."""

    default = (
        "The times of this series cannot be changed as a whole, because single times of it were "
        "changed, left out or added. Nothing was changed. Change single times with scope 'this', "
        "or use SOGo."
    )


class HasParticipants(MailError):
    """The appointment has a participant or an organizer: SOGo could send them mail."""

    default = (
        "The appointment has participants or an organizer, so the mail server could send mail to "
        "them. This connection may not do that. Nothing was changed. Use SOGo for it."
    )


class UnsupportedEvent(MailError):
    """SOGo could read the appointment differently than the add-on, and see participants."""

    default = (
        "The appointment has an unusual form that cannot be changed safely here. Nothing was "
        "changed. Use SOGo for it."
    )


class ForeignCalendar(MailError):
    """The calendar is not the user's own, and the right for others is missing."""

    default = (
        "This calendar belongs to somebody else, and this connection may only write to the "
        "user's own calendars. Nothing was changed."
    )


class Uncertain(TemporaryFailure):
    """The connection was lost before the server confirmed a change."""

    default = "It is not known whether the folder was changed. Look before trying again."


class Busy(TemporaryFailure):
    """This server has no room for the request now. Nothing was done."""

    default = "Too many requests for this mailbox are running. Try again shortly."


class TooMany(TemporaryFailure):
    """The hourly quota of changes through selections is used up. Nothing was done."""

    default = (
        "Too many messages of this mailbox were changed through selections within an hour. "
        "Nothing was done. Try again later."
    )


class ChangeLimit(TemporaryFailure):
    """The quota of calendar changes is used up. Nothing was done."""


class CertificateInvalid(TemporaryFailure):
    """The server could not prove that it is our mail server. Nothing was sent to it."""

    default = (
        "The mail server's certificate could not be verified. The administrator needs to fix this."
    )


class StaleId(MailError):
    default = "This ID is no longer valid because the folder was rebuilt. Search again."


class NotFound(MailError):
    default = "The folder, message or attachment does not exist (any more)."


class NotWritable(InvalidInput):
    """The target is not one of the user's own address books."""

    default = "Only your own address books can be written here."


class Conflict(MailError):
    """The card changed since it was read, or already exists."""

    default = (
        "The contact changed while the add-on was working on it, or a contact of this name "
        "already exists. Read it again and retry once; if it fails again, use SOGo."
    )


class WriteRejected(MailError):
    """SOGo forbade the write (403)."""

    default = "The server did not allow this change to the contact."


class AddressChangeForbidden(MailError):
    """An existing e-mail address would change without the right for it."""

    default = (
        "An existing e-mail address of the contact would change, which this connection does not "
        "allow. Nothing was changed."
    )


class TooLarge(MailError):
    default = "The attachment is larger than this server allows."


class OverQuota(MailError):
    default = "The mailbox is full."


class SenderRefused(MailError):
    default = (
        "The mail server does not allow this mailbox to send with that sender address. "
        "The message was not sent."
    )


class RecipientRefused(MailError):
    default = "The mail server refused at least one recipient. The message was not sent to anyone."


class RateLimited(TemporaryFailure):
    default = (
        "mailcow's own sending limit for this mailbox or domain is reached. "
        "The message was not sent. Try again later."
    )
