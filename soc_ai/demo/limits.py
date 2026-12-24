"""The bounds of the interactive public demo, and the names its parts share.

Only the demo with ``SOC_AI_DEMO_COPIES`` above 0 reads these values. A real
deployment reads none of them, except ``MAX_COPIES``, which bounds the setting.
The module imports nothing, so ``soc_ai.config`` and the fake grid
(``scripts/demo/demo_grid.py``) can import it.

"Measured" marks a value with a test behind it. "Proposed" marks a value that a
person chose. ``scripts/demo/load_check.py`` held all of them together on
2026-12-23: 30 full copies used 410 MB in the image and 459 MB outside of it. Both
numbers count the pages of files.
"""

from __future__ import annotations

# --- Copies ---------------------------------------------------------------

# The highest value that SOC_AI_DEMO_COPIES accepts. Measured: 100 copies added
# about 18 MB in both processes together.
MAX_COPIES = 100
# The largest number that the load check measured in 512 MB, on 1 CPU. The limits below
# fit it. The owner of a deployment chooses the number.
HOSTED_COPIES = 30
# The first value for a host with a small share of one CPU, as render.yaml says.
FREE_PLAN_COPIES = 10
# The value of docker-compose.demo.yml. None of the three is a default.
LOCAL_COPIES = 5
# New copies in total for the process. Proposed.
NEW_COPIES_PER_MINUTE = 10
# New copies of one cookie. The first action makes one, and a visitor who resets
# needs a second one. A loop of an action and a reset uses 2 of the 10 above.
NEW_COPIES_PER_MINUTE_PER_COOKIE = 2
# New copies of one address, and the open copies of one address (control C13 of the
# threat model). An office with 3 visitors fits, and 27 of 30 places stay free.
NEW_COPIES_PER_MINUTE_PER_ADDRESS = 3
COPIES_PER_ADDRESS = 3
# The product can refuse the first action of a visitor. The copy of that action ends,
# and the counts above get it back this many times. Each such copy costs a file and a
# view, so a visitor who goes on uses the counts.
REFUSED_FIRST_WRITES_PER_MINUTE = 5
REFUSED_FIRST_WRITES_PER_MINUTE_PER_ADDRESS = 10
# An address is in use for this time after its last request. It is the idle time that
# makes a copy free for another visitor.
ADDRESS_IN_USE_SECONDS = 5 * 60
# No new copy starts above this resident memory of both processes together. The pages of
# files do not count here, and they add about 45 MB. The highest sum of the load check
# was 459 MB with those pages and 412 MB without them. The stop holds back a new copy
# only, so copies that work can go above it. The host has 512 MB.
NEW_COPY_RSS_STOP_BYTES = 420 * 1024 * 1024
# The life of a copy. Proposed.
COPY_IDLE_SECONDS = 30 * 60
COPY_LIFE_SECONDS = 2 * 60 * 60
# A full demo ends the copy with the longest idle time, from this idle time on.
COPY_EVICT_IDLE_SECONDS = 5 * 60
# The wait for the tasks of a copy that ends.
COPY_END_WAIT_SECONDS = 5

# --- Store file of a copy -------------------------------------------------

# A seeded copy uses 2.1 MB (measured). The worst case is 12 MB for each copy.
STORE_FILE_BYTES = 8 * 1024 * 1024
STORE_JOURNAL_BYTES = 4 * 1024 * 1024
# The compiled SQL statements that all copies share, and those that all readers share.
# Measured: the pages of the console use 200 statements with 173,000 characters, and a
# statement costs 25 to 40 bytes for each character. Each of the two caches is thus
# below 12 MB. With no bound, 1,541 filter combinations ended the app at 512 MB.
COMPILED_STATEMENTS = 300
COMPILED_SQL_CHARS = 300_000

# --- Writes of a visitor --------------------------------------------------

WRITE_BODY_BYTES = 32 * 1024
TYPED_TEXT_CHARS = 2_000
WRITES_PER_MINUTE = 30
# This count, the count of investigations and the count of cases go on after a reset.
WRITES_PER_COPY = 300
# The largest group of the sample data has 25 alerts.
ALERTS_PER_PRESS = 50
CASES_PER_COPY = 20

# --- Investigations -------------------------------------------------------

INVESTIGATIONS_AT_ONCE_PER_COPY = 1
INVESTIGATIONS_PER_COPY = 10
# 3 at once took 17 s at 10 percent of one CPU (measured) with no page open. With the pages
# of 3 visitors in a browser, each one took more than 60 s there and ended with an error.
INVESTIGATIONS_AT_ONCE = 3
# While visitors of more than one address are here, one address has 1 of the 3 places.
INVESTIGATIONS_AT_ONCE_PER_ADDRESS = 1
INVESTIGATION_SECONDS = 180
INVESTIGATION_MODEL_CALLS = 8
INVESTIGATION_TOOL_CALLS = 12

# --- Requests -------------------------------------------------------------

# The part of an IPv6 address that names one client in each limit of an address. A
# provider gives a home a network of /56 or smaller, so a home has one key. With /64,
# ten networks of one home took all copies. A /48 can hold many customers of a
# provider. A mobile provider gives each phone a /64, so 256 phones can share a key.
IPV6_CLIENT_PREFIX = 56
# Measured: one page of the console sends 13 to 27 calls, and a visitor who walks
# through the demo sent up to 174 in one minute. With 120, a fast reader got 429.
API_CALLS_PER_MINUTE = 300
# These two hold for one address, but not for an address that all visitors can share.
# One client there used both of them in seconds, and each new visitor then got 429 for
# each page. A client with 30 cookies already has 9,000 calls in one minute, so the two
# limits stop no such client. The gate and the door still bound its requests.
API_CALLS_PER_MINUTE_NO_COOKIE = 60
NEW_COOKIES_PER_MINUTE = 30
REQUESTS_AT_WORK = 8
REQUESTS_WAITING = 160
# The share of one cookie and of one address in the two values above. Measured: the
# host page sends 27 calls and the hunts page 18, so two tabs send 45 at one time. With
# 20 for a cookie, two tabs at 25 percent of one CPU got 7 refusals. A client with IPv4
# and IPv6 has two addresses. At both shares it has 112 requests here, and 48 of
# another visitor still fit in the 160 that wait. It has 6 of the 8 at work. With 4
# for an address, it had all 8, and a page of another visitor took 2.8 s and not 1.1 s.
REQUESTS_AT_WORK_PER_COOKIE = 3
REQUESTS_AT_WORK_PER_ADDRESS = 3
REQUESTS_IN_GATE_PER_COOKIE = 48
REQUESTS_IN_GATE_PER_ADDRESS = 56
# The requests from the network that the app holds at one time. A request with an
# answer that nobody reads costs about 100 KB until its time limit. Above this
# number, the door refuses a request at once.
REQUESTS_HELD = 256
# The part of one address. The files of the console do not count here.
REQUESTS_HELD_PER_ADDRESS = 64
# The files of the console have places of their own, so a flood of other requests does
# not close the console. Measured: a first load of a page asks for about 75 files, and
# HTTP/2 sends all of them at one time. A file above the share of its address waits for
# its turn. Two addresses at their shares leave 24 places for a third one. At an address
# that all visitors can share, a cookie has the share of an address, and so have all
# requests with no cookie together.
FILES_HELD = 72
FILES_HELD_PER_ADDRESS = 24
# The files that wait. Four visitors at one address who come together ask for 300.
FILES_WAITING = 900
FILES_WAITING_PER_ADDRESS = 400
FILE_WAIT_SECONDS = 30.0
# A file keeps its place until the client has it. So 72 clients that took nothing closed the
# console, and one client was enough at a shared address. When a file waits for this time,
# the places are full, and a slow client loses its place to a file that waits.
FILE_PATIENCE_SECONDS = 1.0
# In full places, a client must take its file with this mean speed, after a first time with
# no demand. The slowest one ends first. By calculation, a browser with 6 connections needs
# 800 kbit in one second. That is too slow while more than 72 files wait. 72 clients that
# keep their places must take 9.4 Mbit in one second, and the largest file ends after 24 s.
# With no file that waits, the limits of TAKE_SECONDS below hold alone.
FILE_FREE_SECONDS = 3.0
# The same with more files that wait than places. One client with 650 connections and a
# cookie for each of them keeps such a queue. Each place then changes after 1 s, so the
# queue takes 9 s. With 3 s it took 27 s, and files of a visitor waited too long.
FILE_FREE_SECONDS_CROWDED = 1.0
FILE_BYTES_PER_SECOND = 16 * 1024
# The page of the console has less than 1 KB. It leaves at once, also when the client takes
# nothing, so nobody can hold these places. The page sets the cookie of a new visitor.
PAGES_HELD = 8
PAGES_WAITING = 92
# A request that waits for its body holds no place of the door. A browser sends the
# body together with the headers, so a slow line needs less than this time. Above the
# number, the wait that is the oldest ends. 100 of them cost about 10 MB.
BODY_SECONDS = 5.0
BODIES_AWAITED = 100
# The requests whose route still works after its answer. A route ends that work in
# less than a second.
TASKS_AFTER_ANSWER = 64

# --- Shared answers of the readers ----------------------------------------

# An answer to a request with a typed search never enters this cache.
ANSWER_CACHE_SECONDS = 30
ANSWER_CACHE_ENTRIES = 200
ANSWER_CACHE_ENTRY_BYTES = 256 * 1024
ANSWER_CACHE_BYTES = 16 * 1024 * 1024
# The longest address and query of a kept answer. The console sends fewer than 100.
ANSWER_CACHE_KEY_CHARS = 512

# --- Cookie ---------------------------------------------------------------

# The browser accepts the prefix __Host- only with Secure, so the plain name
# serves a public origin with http and a loopback name.
COOKIE_NAME = "soc_ai_demo"
COOKIE_NAME_SECURE = "__Host-soc_ai_demo"
COOKIE_ID_BYTES = 16
COOKIE_MAX_AGE_SECONDS = COPY_LIFE_SECONDS

# --- View of the fake grid ------------------------------------------------

# The app names the view of a copy with this header on each request to the grid.
# The value is a random token of the process. It is not the cookie, and the app
# never takes it from the request of a visitor.
GRID_VIEW_HEADER = "X-Demo-View"
# PUT makes the view and DELETE drops it. No route lists the views.
GRID_VIEW_PATH = "/demo-view/{token}"
# secrets.token_urlsafe(24) gives 32 characters of this set.
GRID_VIEW_TOKEN_BYTES = 24
GRID_VIEW_TOKEN_PATTERN = r"[A-Za-z0-9_-]{32}"  # noqa: S105 - a pattern, no secret
GRID_VIEW_DOCUMENTS = 1_000
GRID_VIEW_DOCUMENT_BYTES = 32 * 1024
GRID_VIEW_CASES = CASES_PER_COPY

# --- Memory that goes back to the system ----------------------------------

# The housekeeping gives free memory back after the end of a copy, and after the memory
# of both processes grew by this value. Measured: a load of 75 s adds 87 MB.
GIVE_BACK_GROWTH_BYTES = 8 * 1024 * 1024
# The shortest time between two such steps. Measured: a step holds the app for 0.23 s
# after a load, on one CPU.
GIVE_BACK_SECONDS = 30.0

# --- Reads with no action of the visitor ----------------------------------

# The console repeats reads while a page is open. With this header on a read, the
# visitor did nothing in the last seconds, and the read does not set the idle time of
# the copy back. Without it, a tab that a visitor forgot kept its copy for 2 hours. The
# header needs no trust: a client that leaves it out keeps only its own copy, as each
# plain request does. The console sends it only in the demo with copies.
NO_ACTION_HEADER = "X-Demo-No-Action"

# --- Write-ahead log of a copy --------------------------------------------

# STORE_JOURNAL_BYTES is the bound. A write ends when the log is this much below it.
# The cache of a connection has this size, so a commit adds no more than that.
STORE_LOG_ROOM_BYTES = 1024 * 1024
# Above this size, a new connection empties the log. It waits this long for a read.
STORE_LOG_EMPTY_BYTES = 2 * 1024 * 1024
STORE_LOG_WAIT_MS = 1_000
# After this many waits in a row with no result, a connection waits for the short time
# only, and one of them waits for the long time again after the seconds below.
STORE_LOG_WAITS = 5
STORE_LOG_SHORT_WAIT_MS = 100
STORE_LOG_WAIT_AGAIN_SECONDS = 3
# The steps of SQLite between two checks of the size. SQLite counts them for each
# statement, and a statement that changes one row takes more than 10.
STORE_LOG_CHECK_STEPS = 10

# --- Connections of the server --------------------------------------------

# Only DemoProtocol in soc_ai/demo/edge.py reads these values. docker/demo-entrypoint.sh
# gives it to uvicorn for the demo with copies.
#
# The open connections. A visitor of the HTTP/2 edge of a host uses one for each request.
# Four visitors who come together ask for 300 files and 108 calls, which is 408. The door
# holds 256 requests and 72 files, and 100 requests wait for a body. That leaves 272 for
# files that wait. A connection with a request in the app costs about 100 KB (measured:
# 1,335 of them added 140 MB). A file waits before the app, and an idle connection has no
# request, so both cost less. With one connection more, an idle one ends.
CONNECTIONS = 700
# A connection is not idle in its first seconds, because its first request can still be on
# its way. Measured: with 700 requests at work, a visitor whose request came 50 ms after
# the connection lost 519 of 546 connections. Such young connections have at most one half
# of the places, so a client that opens many of them ends its own.
YOUNG_SECONDS = 2.0
# From the connection, or from the last answer, to the end of the next request line and
# its headers. uvicorn ends a connection with no byte 5 s after an answer.
HEAD_SECONDS = 10.0
# A body has BODY_SECONDS, and the edge then refuses the request with 408. The server ends
# the connection at this time, if that did not happen. The largest body has 32 KB, so a
# line with 7 KB in one second passes.
BODY_STOP_SECONDS = 15.0
# From the request to the first byte of its answer. The slowest page of a load check took
# 60 s at 10 percent of one CPU. A file can wait FILE_WAIT_SECONDS first.
WORK_SECONDS = 180.0
# A client must take an answer with this mean speed, after a first time with no demand.
# The largest file of the console has 387 KB and then takes 6.5 minutes. 24 files at one
# time need a line with 200 kbit in one second.
TAKE_SECONDS = 20.0
TAKE_BYTES_PER_SECOND = 1024
# After the end of a connection, the system still sends at most UNTAKEN_BYTES. It stops
# when the client takes nothing for this time.
LAST_BYTES_SECONDS = 10.0
# A request with all its parts. The largest file at the lowest speed fits.
REQUEST_SECONDS = 600.0
# The buffer of the system for each direction of a connection. Linux doubles it. Without a
# value it grows to 4 MB, and 100 connections took 209 MB. With this one, the 328 places of
# the door hold at most 21 MB there. A line of 100 ms still gets about 400 KB in one second.
SOCKET_BUFFER_BYTES = 32 * 1024
# An answer of this size or less ends before the client took it. A larger one ends when
# the client has all of it. Before that, a slow client that asked for the end of the
# connection could lose the last bytes of a file, because the time above had passed.
UNTAKEN_BYTES = 4 * 1024
