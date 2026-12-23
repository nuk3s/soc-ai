"""The chat actions: the registry, the grounding gate, the proposals and the read views.

A chat turn never writes. A proposal tool of the chat writes one proposal row
(``action_proposals``), and the operator presses the card to make the
change. The press replays the route of the action with the credentials of
the operator (:mod:`soc_ai.webui.inproc`).

* :mod:`.registry` holds :class:`~.registry.ChatAction`, the registry of the
  actions and the routes that are excluded with a reason.
* :mod:`.grounding` holds the deterministic gate that runs before a
  proposal row is written.
* :mod:`.propose` holds the functions that the proposal tools call.
* :mod:`.views` holds the read views of the read tools.
* Each ``catalog_*`` module registers the actions of one area.
"""
