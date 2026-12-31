import os

import checks
import settings


def attachment(name):
    return os.path.join(settings.UPLOADS, "attachments", name)


def avatar(name):
    return checks.inside_uploads("avatars", name)
