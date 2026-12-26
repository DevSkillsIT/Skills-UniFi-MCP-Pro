"""One spelling for a MAC address.

The controller stores `aa:bb:cc:dd:ee:ff`. People paste what the switch, the
label or Windows shows: upper case, dashes, dots or nothing between the digits.
Compared as typed, a device that is right there is reported as not found.
"""

import re
from typing import Any

_FORMS = re.compile(
    r"^(?:[0-9a-f]{2}([:-])(?:[0-9a-f]{2}\1){4}[0-9a-f]{2}|(?:[0-9a-f]{4}\.){2}[0-9a-f]{4}|[0-9a-f]{12})$"
)


def as_mac(value: Any) -> str:
    """`value` in the controller's spelling, or trimmed and otherwise unchanged when it is not a MAC."""
    text = str(value or "").strip()
    if not _FORMS.match(text.lower()):
        return text
    digits = re.sub(r"[^0-9a-f]", "", text.lower())
    return ":".join(digits[i : i + 2] for i in range(0, 12, 2))
