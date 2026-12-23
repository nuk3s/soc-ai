"""The handlers of the bulk verbs, one module for each item type.

Importing the package imports each module, and each module registers its
handler with :func:`soc_ai.webui.bulk_verbs.register`. A module that
registers nothing leaves its type out of every preview: the plan offers no
verb for it.

:mod:`._archive` gives :class:`~._archive.ArchiveMixin`, the archive and the
restore of the four types that hold the archive state.
"""

from __future__ import annotations

from soc_ai.webui.bulk_handlers import (  # noqa: F401 - each module registers its handler
    alert_group,
    campaign,
    hunt,
    investigation,
    lead,
    notification,
    rule,
)
