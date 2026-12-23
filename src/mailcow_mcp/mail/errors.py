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


class StaleId(MailError):
    default = "This ID is no longer valid because the folder was rebuilt. Search again."


class NotFound(MailError):
    default = "The folder, message or attachment does not exist (any more)."


class TooLarge(MailError):
    default = "The attachment is larger than this server allows."
