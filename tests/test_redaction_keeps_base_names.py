"""F7: each name that the redaction of release 1.6.3 replaced is still replaced.

The lane that closed finding F7 changed the rules for paths and for the first
label of a host name. Two reviews found a name that the older code replaced and
the newer code left in clear. This test holds the output of the older code
(commit 0a0536e0e) as constants, from a real call of its ``EgressGuard`` on the
payloads below. The current output can replace more names. It must not leave one
in clear that the older output replaced. The values are harmless test values.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from typing import Any

import pytest
from soc_ai.agent.egress_guard import EgressGuard

_SUFFIX = ".corp.example"


def _home(user: str, **more: Any) -> dict[str, Any]:
    """A home path in a command line, and the user alone in a text."""
    return {
        "process": {"command_line": f"cat /home/{user}/.ssh/id_rsa"},
        "message": f"session opened for {user} by root",
        **more,
    }


_QUERY: tuple[str | None, Any] = (None, {"dns": {"query": {"name": "wilson.corp.example"}}})
_IN_TEXT: tuple[str | None, Any] = (None, {"message": "seen wilson.corp.example here"})
_SU: tuple[str | None, Any] = (
    None,
    {"process": {"command_line": "su wilson"}, "message": "session opened for wilson by root"},
)


def _text(message: str) -> tuple[str | None, Any]:
    return (None, {"message": message})


# The payloads that one guard reads, in order: the tool name and the object.
PAYLOADS: dict[str, list[tuple[str | None, Any]]] = {
    # The panel strings of F7.
    "panel home": [
        (None, {"message": "home /home/kvhome.whiskey/docs", "user": {"name": "kvhome"}}),
        (None, "logon of kvhome"),
    ],
    "panel home, no field": [
        (None, {"message": "home /home/kvhome.whiskey/docs", "note": "logon of kvhome"}),
        (None, "logon of kvhome"),
    ],
    "panel macos": [(None, {"message": "mac /Users/kvmac.echo/Library", "note": "kvmac on"})],
    "panel workstation": [(None, {"message": "box DESKTOP-KVQ21G. Next box DESKTOP-KVQ21G here"})],
    "panel logon": [
        (None, {"message": "logon KVCORP\\kvlast.whiskey. Also KVCORP\\kvhome ran it"}),
        (None, "kvhome and kvlast.whiskey logged on"),
    ],
    "panel plain logon": [(None, {"message": "logon KVCORP\\kvplainone. Also user=kvplainone"})],
    "panel profile": [
        (None, {"message": "win C:\\Users\\kvwin.tango\\Desktop", "note": "kvwin.tango logged on"})
    ],
    "panel doubled profile": [
        (None, {"message": "win C:\\\\Users\\\\kvwin.tango\\\\Desktop", "note": "kvwin.tango on"})
    ],
    "panel first label": [
        (None, {"host": {"name": "kvbarehostb.corp.example"}, "message": "text KVBAREHOSTB again"})
    ],
    # Review 1: words of the evidence, the mounts, and two keys of one host.
    "review 1 words": [
        (
            None,
            {
                "dns": {"query": {"name": "powershell.corp.example"}},
                "event": {"severity": 3},
                "process": {"command_line": "powershell -enc SQBFAFgA; mimikatz sekurlsa"},
                "user": {"name": "kvhome"},
                "message": "kvhome ran powershell",
            },
        )
    ],
    "review 1 mounts": [
        (None, {"message": f"open {path}", "note": "kvmac and kvwin.tango logged on"})
        for path in (
            "/System/Volumes/Data/Users/kvmac.echo/x",
            "/mnt/c/Users/kvwin.tango/x",
            "smb://fs/Users/kvmac.echo/x",
        )
    ],
    "review 1 keys": [(None, {"buckets": {"kvbare.corp.example": 5, "kvbare": 7}})],
    # Review 2: the short names of the host fields, and the web paths.
    "review 2 hostname": [
        (None, {"hostname": "kvfin.site.corp.example", "message": "logon on KVFIN by x"}),
        (None, {"hostname": "fleet.corp.example", "message": "logon on FLEET by x"}),
    ],
    "review 2 far end": [
        (None, {"tls": {"client": {"server_name": "kvfin.corp.example"}}, "message": "on KVFIN"})
    ],
    "review 2 far end, evidence word": [
        (None, {"tls": {"client": {"server_name": "fleet.corp.example"}}, "message": "on FLEET"})
    ],
    "review 2 web users": [
        (
            None,
            {
                "url": {"path": "/Users/ntdsutil/x /Users/powershell/y"},
                "process": {"command_line": "powershell -c ntdsutil ifm"},
            },
        )
    ],
    "review 2 web home": [
        (
            None,
            {
                "url": {"path": "/home/ntdsutil/x"},
                "process": {"command_line": "powershell -c ntdsutil ifm"},
            },
        )
    ],
    # Review 3: a user of a home path that is also a common word.
    **{
        f"review 3 {user}": [(None, _home(user))]
        for user in ("wilson", "grant", "mark", "will", "bill", "rose", "hope", "ruby")
    },
    # Repair round 3.
    "a plain user": [(None, _home("kvhome")), (None, "logon of KVHOME")],
    "a tool as the user": [(None, _home("powershell"))],
    "a dotted user, first part alone": [(None, _home("kvhome.whiskey", note="logon of kvhome"))],
    "a dotted evidence word": [(None, _home("mark.whiskey", note="logon of mark"))],
    "a user in a file path": [
        (None, {"file": {"path": "/home/wilson/x"}, "note": "logon of wilson"}),
        (None, "wilson and Wilson logged on"),
    ],
    "a user in a web path": [
        (None, {"url": {"path": "/home/kvhome/x"}, "note": "logon of kvhome"}),
        (None, {"payload_printable": "GET /home/wilson/x HTTP/1.1", "note": "logon of wilson"}),
    ],
    "a web path first, a host path next": [
        (None, {"url": {"path": "/home/powershell/x"}}),
        (None, _home("powershell")),
    ],
    "a user with the name of a queried host": [
        (None, {"dns": {"query": {"name": "wilson.corp.example"}}}),
        (None, {**_home("wilson"), "rule": {"name": "ET INFO wilson"}}),
    ],
    "a user that the command line repeats": [
        (
            None,
            {
                "process": {"command_line": "su kvhome -c 'ls /home/kvhome/x'"},
                "rule": {"name": "kvhome watch"},
                "message": "kvhome logged on",
            },
        )
    ],
    "a user in rule text": [
        (None, {"user": {"name": "kvhome"}}),
        (
            "t_get_rule_content",
            {"public_id": "9", "title": "kvhome logon", "author": "kvauthor", "content": "kvhome"},
        ),
        (None, "rule of kvauthor"),
    ],
    "credential keys": [
        (None, {"message": "login user=kvkey ok, account: kvacct failed", "note": "kvkey, kvacct"})
    ],
    "a user of a shared profile": [
        (None, {"message": "C:\\Users\\shared\\x", "note": "share for shared accounts"})
    ],
    # Review 4: a name of the traffic, then a text that names a user or a machine,
    # then a command line that holds the word.
    "review 4 user key": [_QUERY, _text("sshd: failed login user=wilson"), _SU],
    "review 4 user key, upper case": [_QUERY, _text("failed login user=WILSON"), _SU],
    "review 4 full name in text": [_IN_TEXT, _text("sshd: failed login user=wilson"), _SU],
    "review 4 account name": [_QUERY, _text("Account Name:  wilson"), _SU],
    "review 4 json key": [_QUERY, _text('x "TargetUserName": "wilson" y'), _SU],
    "review 4 logon name": [_QUERY, _text("logon KVCORP\\wilson ok"), _SU],
    "review 4 logon domain": [_QUERY, _text("logon WILSON\\kvhome ok"), _SU],
    "review 4 account domain": [_QUERY, _text("Account Domain:  wilson"), _SU],
    "review 4 share": [_QUERY, _text("open \\\\wilson\\share now"), _SU],
    "review 4 host header": [_QUERY, _text("GET / HTTP/1.1\r\nHost: wilson\r\n"), _SU],
    "review 4 one text": [
        _text("seen wilson.corp.example, open \\\\wilson\\share now"),
        _SU,
    ],
    "review 4 dotted user": [_QUERY, _text("cat /home/wilson.whiskey/x"), _SU],
    "review 4 host field, upper case": [
        _QUERY,
        (None, {"host": {"name": "WILSON.CORP.EXAMPLE"}}),
        _SU,
    ],
    "review 4 host field, other domain": [
        _QUERY,
        (None, {"host": {"name": "wilson.site.corp.example"}}),
        _SU,
    ],
    # Review 4: a weaker rule labelled the name in its place first.
    "review 4 share, then a dotted user": [
        _text("open \\\\mark\\share now"),
        _text("cat /home/mark.whiskey/x"),
        _text("logon of mark"),
    ],
    "review 4 web path, then a dotted user": [
        (None, {"url": {"path": "/home/powershell/x"}}),
        _text("cat /home/powershell.whiskey/x"),
        _text("logon of powershell"),
    ],
    "review 4 web path, then a host field": [
        (None, {"url": {"path": "/home/powershell/x"}}),
        (None, {"host": {"name": "powershell.corp.example"}}),
        _text("logon on powershell"),
    ],
    "review 4 web path, then a share": [
        (None, {"url": {"path": "/Users/wilson/x"}}),
        _text("open \\\\wilson\\share now"),
        _text("logon on wilson"),
    ],
    "review 4 user field, then a dotted user": [
        (None, {"user": {"name": "mark"}}),
        _text("cat /home/MARK.whiskey/x"),
        _text("logon of mark"),
    ],
    "review 4 dotted user alone": [
        _text("cat /home/kvhome.whiskey/x"),
        _text("logon of kvhome"),
    ],
}

# The output of commit 0a0536e0e for each payload, and the names of its map.
BASE: dict[str, tuple[list[Any], list[str]]] = {
    "panel home": (
        [
            {"message": "home /home/USER_01.whiskey/docs", "user": {"name": "USER_01"}},
            "logon of USER_01",
        ],
        ["kvhome"],
    ),
    "panel home, no field": (
        [
            {"message": "home /home/USER_01.whiskey/docs", "note": "logon of USER_01"},
            "logon of USER_01",
        ],
        ["kvhome"],
    ),
    "panel macos": ([{"message": "mac /Users/kvmac.echo/Library", "note": "kvmac on"}], []),
    "panel workstation": (
        [{"message": "box DESKTOP-KVQ21G. Next box HOST_01 here"}],
        ["DESKTOP-KVQ21G"],
    ),
    "panel logon": (
        [
            {"message": "logon HOST_01\\kvlast.whiskey. Also HOST_01\\USER_01 ran it"},
            "USER_01 and kvlast.whiskey logged on",
        ],
        ["KVCORP", "kvhome"],
    ),
    "panel plain logon": (
        [{"message": "logon KVCORP\\kvplainone. Also user=USER_01"}],
        ["kvplainone"],
    ),
    "panel profile": (
        [{"message": "win C:\\Users\\USER_01\\Desktop", "note": "USER_01 logged on"}],
        ["kvwin.tango"],
    ),
    "panel doubled profile": (
        [{"message": "win C:\\\\HOST_01\\\\kvwin.tango\\\\Desktop", "note": "kvwin.tango on"}],
        ["Users"],
    ),
    "panel first label": (
        [{"host": {"name": "HOST_01"}, "message": "text HOST_01 again"}],
        ["kvbarehostb", "kvbarehostb.corp.example"],
    ),
    "review 1 words": (
        [
            {
                "dns": {"query": {"name": "HOST_01"}},
                "event": {"severity": 3},
                "process": {"command_line": "powershell -enc SQBFAFgA; mimikatz sekurlsa"},
                "user": {"name": "USER_01"},
                "message": "USER_01 ran powershell",
            }
        ],
        ["kvhome", "powershell.corp.example"],
    ),
    "review 1 mounts": (
        [
            {
                "message": "open /System/Volumes/Data/Users/kvmac.echo/x",
                "note": "kvmac and kvwin.tango logged on",
            },
            {
                "message": "open /mnt/c/Users/kvwin.tango/x",
                "note": "kvmac and kvwin.tango logged on",
            },
            {
                "message": "open smb://fs/Users/kvmac.echo/x",
                "note": "kvmac and kvwin.tango logged on",
            },
        ],
        [],
    ),
    "review 1 keys": ([{"buckets": {"HOST_01": 5, "kvbare": 7}}], ["kvbare.corp.example"]),
    "review 2 hostname": (
        [
            {"hostname": "HOST_01", "message": "logon on HOST_01 by x"},
            {"hostname": "HOST_02", "message": "logon on HOST_02 by x"},
        ],
        ["fleet", "fleet.corp.example", "kvfin", "kvfin.site.corp.example"],
    ),
    "review 2 far end": (
        [{"tls": {"client": {"server_name": "HOST_01"}}, "message": "on HOST_01"}],
        ["kvfin", "kvfin.corp.example"],
    ),
    "review 2 far end, evidence word": (
        [{"tls": {"client": {"server_name": "HOST_01"}}, "message": "on HOST_01"}],
        ["fleet", "fleet.corp.example"],
    ),
    "review 2 web users": (
        [
            {
                "url": {"path": "/Users/ntdsutil/x /Users/powershell/y"},
                "process": {"command_line": "powershell -c ntdsutil ifm"},
            }
        ],
        [],
    ),
    "review 2 web home": (
        [
            {
                "url": {"path": "/home/USER_01/x"},
                "process": {"command_line": "powershell -c USER_01 ifm"},
            }
        ],
        ["ntdsutil"],
    ),
    "review 3 wilson": (
        [
            {
                "process": {"command_line": "cat /home/USER_01/.ssh/id_rsa"},
                "message": "session opened for USER_01 by root",
            }
        ],
        ["wilson"],
    ),
    "review 3 grant": (
        [
            {
                "process": {"command_line": "cat /home/USER_01/.ssh/id_rsa"},
                "message": "session opened for USER_01 by root",
            }
        ],
        ["grant"],
    ),
    "review 3 mark": (
        [
            {
                "process": {"command_line": "cat /home/USER_01/.ssh/id_rsa"},
                "message": "session opened for USER_01 by root",
            }
        ],
        ["mark"],
    ),
    "review 3 will": (
        [
            {
                "process": {"command_line": "cat /home/USER_01/.ssh/id_rsa"},
                "message": "session opened for USER_01 by root",
            }
        ],
        ["will"],
    ),
    "review 3 bill": (
        [
            {
                "process": {"command_line": "cat /home/USER_01/.ssh/id_rsa"},
                "message": "session opened for USER_01 by root",
            }
        ],
        ["bill"],
    ),
    "review 3 rose": (
        [
            {
                "process": {"command_line": "cat /home/USER_01/.ssh/id_rsa"},
                "message": "session opened for USER_01 by root",
            }
        ],
        ["rose"],
    ),
    "review 3 hope": (
        [
            {
                "process": {"command_line": "cat /home/USER_01/.ssh/id_rsa"},
                "message": "session opened for USER_01 by root",
            }
        ],
        ["hope"],
    ),
    "review 3 ruby": (
        [
            {
                "process": {"command_line": "cat /home/USER_01/.ssh/id_rsa"},
                "message": "session opened for USER_01 by root",
            }
        ],
        ["ruby"],
    ),
    "a plain user": (
        [
            {
                "process": {"command_line": "cat /home/USER_01/.ssh/id_rsa"},
                "message": "session opened for USER_01 by root",
            },
            "logon of USER_01",
        ],
        ["kvhome"],
    ),
    "a tool as the user": (
        [
            {
                "process": {"command_line": "cat /home/USER_01/.ssh/id_rsa"},
                "message": "session opened for USER_01 by root",
            }
        ],
        ["powershell"],
    ),
    "a dotted user, first part alone": (
        [
            {
                "process": {"command_line": "cat /home/USER_01.whiskey/.ssh/id_rsa"},
                "message": "session opened for kvhome.whiskey by root",
                "note": "logon of USER_01",
            }
        ],
        ["kvhome"],
    ),
    "a dotted evidence word": (
        [
            {
                "process": {"command_line": "cat /home/USER_01.whiskey/.ssh/id_rsa"},
                "message": "session opened for mark.whiskey by root",
                "note": "logon of USER_01",
            }
        ],
        ["mark"],
    ),
    "a user in a file path": (
        [
            {"file": {"path": "/home/USER_01/x"}, "note": "logon of USER_01"},
            "USER_01 and USER_01 logged on",
        ],
        ["wilson"],
    ),
    "a user in a web path": (
        [
            {"url": {"path": "/home/USER_01/x"}, "note": "logon of USER_01"},
            {"payload_printable": "GET /home/USER_02/x HTTP/1.1", "note": "logon of USER_02"},
        ],
        ["kvhome", "wilson"],
    ),
    "a web path first, a host path next": (
        [
            {"url": {"path": "/home/USER_01/x"}},
            {
                "process": {"command_line": "cat /home/USER_01/.ssh/id_rsa"},
                "message": "session opened for USER_01 by root",
            },
        ],
        ["powershell"],
    ),
    "a user with the name of a queried host": (
        [
            {"dns": {"query": {"name": "HOST_01"}}},
            {
                "process": {"command_line": "cat /home/USER_01/.ssh/id_rsa"},
                "message": "session opened for USER_01 by root",
                "rule": {"name": "ET INFO USER_01"},
            },
        ],
        ["wilson", "wilson.corp.example"],
    ),
    "a user that the command line repeats": (
        [
            {
                "process": {"command_line": "su USER_01 -c 'ls /home/USER_01/x'"},
                "rule": {"name": "USER_01 watch"},
                "message": "USER_01 logged on",
            }
        ],
        ["kvhome"],
    ),
    "a user in rule text": (
        [
            {"user": {"name": "USER_01"}},
            {"public_id": "9", "title": "USER_01 logon", "author": "USER_02", "content": "USER_01"},
            "rule of USER_02",
        ],
        ["kvauthor", "kvhome"],
    ),
    "credential keys": (
        [{"message": "login user=USER_01 ok, account: USER_02 failed", "note": "USER_01, USER_02"}],
        ["kvacct", "kvkey"],
    ),
    "a user of a shared profile": (
        [{"message": "C:\\Users\\USER_01\\x", "note": "share for USER_01 accounts"}],
        ["shared"],
    ),
    "review 4 user key": (
        [
            {"dns": {"query": {"name": "HOST_01"}}},
            {"message": "sshd: failed login user=USER_01"},
            {
                "process": {"command_line": "su USER_01"},
                "message": "session opened for USER_01 by root",
            },
        ],
        ["wilson", "wilson.corp.example"],
    ),
    "review 4 user key, upper case": (
        [
            {"dns": {"query": {"name": "HOST_01"}}},
            {"message": "failed login user=USER_01"},
            {
                "process": {"command_line": "su USER_01"},
                "message": "session opened for USER_01 by root",
            },
        ],
        ["WILSON", "wilson.corp.example"],
    ),
    "review 4 full name in text": (
        [
            {"message": "seen HOST_01 here"},
            {"message": "sshd: failed login user=USER_01"},
            {
                "process": {"command_line": "su USER_01"},
                "message": "session opened for USER_01 by root",
            },
        ],
        ["wilson", "wilson.corp.example"],
    ),
    "review 4 account name": (
        [
            {"dns": {"query": {"name": "HOST_01"}}},
            {"message": "Account Name:  USER_01"},
            {
                "process": {"command_line": "su USER_01"},
                "message": "session opened for USER_01 by root",
            },
        ],
        ["wilson", "wilson.corp.example"],
    ),
    "review 4 json key": (
        [
            {"dns": {"query": {"name": "HOST_01"}}},
            {"message": 'x "TargetUserName": "USER_01" y'},
            {
                "process": {"command_line": "su USER_01"},
                "message": "session opened for USER_01 by root",
            },
        ],
        ["wilson", "wilson.corp.example"],
    ),
    "review 4 logon name": (
        [
            {"dns": {"query": {"name": "HOST_01"}}},
            {"message": "logon HOST_02\\USER_01 ok"},
            {
                "process": {"command_line": "su USER_01"},
                "message": "session opened for USER_01 by root",
            },
        ],
        ["KVCORP", "wilson", "wilson.corp.example"],
    ),
    "review 4 logon domain": (
        [
            {"dns": {"query": {"name": "HOST_01"}}},
            {"message": "logon HOST_02\\USER_01 ok"},
            {
                "process": {"command_line": "su HOST_02"},
                "message": "session opened for HOST_02 by root",
            },
        ],
        ["WILSON", "kvhome", "wilson.corp.example"],
    ),
    "review 4 account domain": (
        [
            {"dns": {"query": {"name": "HOST_01"}}},
            {"message": "Account Domain:  HOST_02"},
            {
                "process": {"command_line": "su HOST_02"},
                "message": "session opened for HOST_02 by root",
            },
        ],
        ["wilson", "wilson.corp.example"],
    ),
    "review 4 share": (
        [
            {"dns": {"query": {"name": "HOST_01"}}},
            {"message": "open \\\\HOST_02\\share now"},
            {
                "process": {"command_line": "su HOST_02"},
                "message": "session opened for HOST_02 by root",
            },
        ],
        ["wilson", "wilson.corp.example"],
    ),
    "review 4 host header": (
        [
            {"dns": {"query": {"name": "HOST_01"}}},
            {"message": "GET / HTTP/1.1\r\nHost: HOST_02\r\n"},
            {
                "process": {"command_line": "su HOST_02"},
                "message": "session opened for HOST_02 by root",
            },
        ],
        ["wilson", "wilson.corp.example"],
    ),
    "review 4 one text": (
        [
            {"message": "seen HOST_01, open \\\\HOST_02\\share now"},
            {
                "process": {"command_line": "su HOST_02"},
                "message": "session opened for HOST_02 by root",
            },
        ],
        ["wilson", "wilson.corp.example"],
    ),
    "review 4 dotted user": (
        [
            {"dns": {"query": {"name": "HOST_01"}}},
            {"message": "cat /home/USER_01.whiskey/x"},
            {
                "process": {"command_line": "su USER_01"},
                "message": "session opened for USER_01 by root",
            },
        ],
        ["wilson", "wilson.corp.example"],
    ),
    "review 4 host field, upper case": (
        [
            {"dns": {"query": {"name": "HOST_01"}}},
            {"host": {"name": "HOST_01"}},
            {
                "process": {"command_line": "su HOST_01"},
                "message": "session opened for HOST_01 by root",
            },
        ],
        ["WILSON", "WILSON.CORP.EXAMPLE", "wilson.corp.example"],
    ),
    "review 4 host field, other domain": (
        [
            {"dns": {"query": {"name": "HOST_01"}}},
            {"host": {"name": "HOST_02"}},
            {
                "process": {"command_line": "su HOST_02"},
                "message": "session opened for HOST_02 by root",
            },
        ],
        ["wilson", "wilson.corp.example", "wilson.site.corp.example"],
    ),
    "review 4 share, then a dotted user": (
        [
            {"message": "open \\\\HOST_01\\share now"},
            {"message": "cat /home/HOST_01.whiskey/x"},
            {"message": "logon of HOST_01"},
        ],
        ["mark"],
    ),
    "review 4 web path, then a dotted user": (
        [
            {"url": {"path": "/home/USER_01/x"}},
            {"message": "cat /home/USER_01.whiskey/x"},
            {"message": "logon of USER_01"},
        ],
        ["powershell"],
    ),
    "review 4 web path, then a host field": (
        [
            {"url": {"path": "/home/USER_01/x"}},
            {"host": {"name": "HOST_01"}},
            {"message": "logon on USER_01"},
        ],
        ["powershell", "powershell.corp.example"],
    ),
    "review 4 web path, then a share": (
        [
            {"url": {"path": "/Users/wilson/x"}},
            {"message": "open \\\\HOST_01\\share now"},
            {"message": "logon on HOST_01"},
        ],
        ["wilson"],
    ),
    "review 4 user field, then a dotted user": (
        [
            {"user": {"name": "USER_01"}},
            {"message": "cat /home/USER_01.whiskey/x"},
            {"message": "logon of USER_01"},
        ],
        ["MARK", "mark"],
    ),
    "review 4 dotted user alone": (
        [{"message": "cat /home/USER_01.whiskey/x"}, {"message": "logon of USER_01"}],
        ["kvhome"],
    ),
}

# The names that the older output replaced and the current one leaves on purpose.
# docs/SAFETY_MODEL.md and the changelog state the two losses of a name.
_DECLARED: dict[str, frozenset[str]] = {
    # The folder ``Users`` of ``C:\\\\Users``, which the older code read as a host.
    # It names nobody.
    "panel doubled profile": frozenset({"Users"}),
    # Only a field for the far end of a connection names the host, and its first
    # label is a word of the evidence list.
    "review 2 far end, evidence word": frozenset({"FLEET"}),
    # The path of a web request holds a word of the evidence list.
    "review 2 web home": frozenset({"ntdsutil"}),
}


def _guard() -> EgressGuard:
    return EgressGuard(extra_hosts=(), extra_suffixes=(_SUFFIX,))


def _strings(obj: Any) -> Iterator[str]:
    """Each string of *obj* in a fixed order. A key counts as one."""
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for key, value in obj.items():
            yield str(key)
            yield from _strings(value)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            yield from _strings(item)


def _holds(text: str, name: str) -> bool:
    return re.search(rf"(?<!\w){re.escape(name)}(?!\w)", text, re.IGNORECASE) is not None


def _left_in_clear(case: str) -> set[str]:
    """The names that the older output of *case* replaced and the current one holds."""
    guard = _guard()
    left: set[str] = set()
    outputs, names = BASE[case]
    for (tool, raw), base in zip(PAYLOADS[case], outputs, strict=True):
        out = guard.sanitize_obj(raw, tool_name=tool)
        for was, old, new in zip(_strings(raw), _strings(base), _strings(out), strict=True):
            left |= {
                name
                for name in names
                if _holds(was, name) and not _holds(old, name) and _holds(new, name)
            }
    return left


def test_the_constants_cover_each_payload() -> None:
    assert list(BASE) == list(PAYLOADS)
    # The comparison is not empty: the older code replaced a name in most cases.
    assert (
        sum(
            json.dumps(out) != json.dumps([r for _, r in PAYLOADS[c]])
            for c, (out, _) in BASE.items()
        )
        > 25
    )


@pytest.mark.parametrize("case", list(PAYLOADS))
def test_a_name_that_the_base_replaced_is_still_replaced(case: str) -> None:
    left = _left_in_clear(case)
    assert {n.lower() for n in left} == {n.lower() for n in _DECLARED.get(case, frozenset())}


@pytest.mark.parametrize("case", [c for c in PAYLOADS if c.startswith("review 4")])
@pytest.mark.parametrize("next_turn", [False, True], ids=["one guard", "a new chat turn"])
def test_the_residue_check_knows_the_name_too(case: str, next_turn: bool) -> None:
    """The strict mode blocks the raw text. A name that no rule dropped is residue."""
    guard = _guard()
    payloads = PAYLOADS[case]
    for tool, raw in payloads[:-1]:
        guard.sanitize_obj(raw, tool_name=tool)
    if next_turn:
        labels = json.loads(json.dumps(guard.export_labels()))
        guard = _guard()
        guard.seed_labels(labels)
    out = guard.sanitize_obj(payloads[-1][1])
    name = next(
        n for n in ("wilson", "mark", "powershell", "kvhome") if _holds(json.dumps(payloads), n)
    )
    assert not any(_holds(text, name) for text in _strings(out))
    found = guard.residue(str(payloads[-1][1]["message"]))
    assert [line.lower() for line in found] == [f"residual learned value: {name}"]


def test_the_folded_strict_aliases_follow_the_strict_aliases() -> None:
    """The text rules read the folded set, so a stale entry would change a result."""

    def held(guard: EgressGuard) -> set[str]:
        mapping = guard._mapping
        assert mapping.strict_folds == {v.casefold() for v in mapping.strict_aliases}
        return mapping.strict_folds

    def query(name: str) -> dict[str, Any]:
        return {"dns": {"query": {"name": f"{name}{_SUFFIX}"}}}

    first = EgressGuard(extra_hosts=(), extra_suffixes=(_SUFFIX,))
    for name in ("Wilson", "kvtool", "kvother"):
        first.sanitize_obj(query(name))
    assert held(first) == {"wilson", "kvtool", "kvother"}

    # A new chat turn starts from the stored labels.
    guard = EgressGuard(extra_hosts=(), extra_suffixes=(_SUFFIX,))
    guard.seed_labels(first.export_labels())
    assert held(guard) == {"wilson", "kvtool", "kvother"}
    # A user field lifts the mark. A command line drops the alias.
    guard.sanitize_obj({"user": {"name": "wilson"}})
    assert held(guard) == {"kvtool", "kvother"}
    guard.sanitize_obj({"process": {"command_line": "kvtool --list"}})
    assert held(guard) == {"kvother"}
