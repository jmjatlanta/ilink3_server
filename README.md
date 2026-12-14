# iLink 3 compliance test server

A C++20 server that speaks the CME Group **iLink 3** binary order entry protocol (FIXP session layer +
SBE-encoded messages). Client developers connect to it to check that their software follows the
protocol. Each **login** selects a test **scenario**: the server behaves in a particular way for that
login (rejects the logon, opens a sequence gap, goes silent, …) and checks that the client reacts
correctly.

Every protocol violation is written to a **compliance log**, with the UTC time and the login
(Session/Firm and AccessKeyID) that committed it.

## Build

Requirements: CMake ≥ 3.16 and a C++20 compiler (Clang or GCC) on macOS or Linux. There are no
third-party dependencies; SHA-256/HMAC are implemented in-tree.

```sh
cmake -S . -B build -G Ninja        # or omit -G Ninja
cmake --build build
ctest --test-dir build              # or: build/ilink3_tests
```

Targets:

| Binary                        | Purpose                                                    |
|-------------------------------|------------------------------------------------------------|
| `build/ilink3_server`         | the test server                                            |
| `build/ilink3_example_client` | a compliant reference client (logon, order, cancel, terminate) |
| `build/ilink3_tests`          | unit and end-to-end tests                                  |

## Run

```sh
build/ilink3_server --users config/users.conf --port 10000 --log ilink3_compliance.log
build/ilink3_example_client --port 10000      # smoke test, uses the NRM/TEST1 login
```

`build/ilink3_server --help` lists all options (keep-alive range, clock skew tolerance, retransmit
limit, logon timeout, `--verbose` message tracing, `--list-scenarios`).

## Logins and scenarios

Logins are defined in `config/users.conf`, one per line:

```
<session(3)> <firm(<=5)> <access_key_id(<=20)> <secret_key(base64url)> <scenario>
```

The client authenticates exactly as with CME: the `AccessKeyID` identifies the login and the
`HMACSignature` in Negotiate/Establish is HMAC-SHA256 (keyed with the base64url-decoded secret) over the
canonical request (`RequestTimestamp\nUUID\nSession\nFirm` for Negotiate; Establish appends
`\nTradingSystemName\nTradingSystemVersion\nTradingSystemVendor\nNextSeqNo\nKeepAliveInterval`).

The sample file defines one login per scenario (firm `TEST1`):

| Session | Scenario            | Server behaviour                                         | What the client must do                                               |
|---------|---------------------|----------------------------------------------------------|-----------------------------------------------------------------------|
| `NRM`   | `normal`            | Acks everything: 514→522, 515→531, 516→534, 518→519; unknown orders get 535/536; other templates get BusinessReject | Follow the protocol                                  |
| `RJN`   | `reject_negotiate`  | Every Negotiate → NegotiationReject, connection closed shortly after | Handle the reject; never send Establish or application messages |
| `RJE`   | `reject_establish`  | Negotiate OK, every Establish → EstablishmentReject       | Handle the reject; never send application messages                    |
| `ORJ`   | `order_reject`      | Every NewOrderSingle → ExecutionReportReject              | Handle the reject                                                      |
| `BRJ`   | `business_reject`   | Every application message → BusinessReject                | Handle the reject                                                      |
| `FIL`   | `fill`              | NewOrderSingle → ExecutionReportNew + full fill (525)     | Process the fill                                                       |
| `GAP`   | `sequence_gap`      | Withholds the ack of the first order and sends Sequence announcing the higher NextSeqNo | Send RetransmitRequest covering the gap within one KeepAliveInterval; accept the Retransmission and PossRetransFlag=1 replay |
| `RTR`   | `retransmit_reject` | Same gap, but RetransmitRequest → RetransmitReject        | Handle the reject                                                      |
| `NAP`   | `not_applied`       | Second application message is answered with NotApplied    | Within one KeepAliveInterval, send Sequence or resend with new SeqNums  |
| `SIL`   | `silent_server`     | Sends nothing after EstablishmentAck                      | After one KeepAliveInterval send Sequence(KeepAliveIntervalLapsed=1); after another, Terminate |
| `TRM`   | `server_terminate`  | Sends Terminate shortly after establishment               | Reply with Terminate, send nothing else                                |

Session state (UUID, sequence numbers, sent messages, orders) is kept per login across TCP
connections, so clients can disconnect and re-Establish the same UUID, request retransmission of the
previous UUID (`LastUUID`), and so on. Two simultaneous connections for one login are refused.

## Checks performed for every login

In addition to the scenario-specific expectations above, every message is checked against the
protocol. Violations are logged and, where CME would, the server answers with the matching reject or
Terminate error code.

| Area | Rules (as they appear in the log) |
|------|-----------------------------------|
| Framing / decoding | `INVALID_SOFH` (length/encoding type 0xCAFE, little-endian), `INVALID_SCHEMA_ID`, `UNKNOWN_TEMPLATE_ID`, `EXCHANGE_MESSAGE_FROM_CLIENT`, `BLOCK_LENGTH_TOO_SHORT`, `INVALID_MESSAGE_LENGTH` (block + groups + var data must equal the SOFH length) |
| Negotiate / Establish | `HMAC_SIGNATURE_INVALID`, `UNKNOWN_ACCESS_KEY`, `SESSION_FIRM_MISMATCH`, `NEGOTIATE_MISSING_FIELD` / `ESTABLISH_MISSING_FIELD`, `NEGOTIATE_INVALID_FIELD` / `ESTABLISH_INVALID_FIELD` (empty or non-printable strings), `UUID_NOT_INCREASING`, `REQUEST_TIMESTAMP_NOT_INCREASING`, `CLOCK_SKEW`, `KEEPALIVE_OUT_OF_RANGE`, `ESTABLISH_WITHOUT_NEGOTIATE`, `ESTABLISH_UUID_MISMATCH`, `ALREADY_NEGOTIATED`, `NEGOTIATE_WHILE_ESTABLISHED`, `ALREADY_ESTABLISHED`, `CREDENTIALS_NOT_EMPTY`, `DUPLICATE_CONNECTION`, `LOGON_TIMEOUT` |
| Session state | `UNNEGOTIATED`, `NOT_ESTABLISHED`, `MESSAGE_AFTER_TERMINATE`, `NO_TERMINATE_RESPONSE`, `DISCONNECT_WITHOUT_TERMINATE`, `INVALID_UUID` |
| Sequencing | `SEQ_NUM_TOO_LOW` (reused SeqNum → Terminate 11), `CLIENT_SEQUENCE_GAP` (→ NotApplied), `NEXT_SEQ_NO_TOO_LOW` (→ Terminate 10), `FIRST_SEQ_NO_NOT_ONE` |
| Keep alive | `KEEPALIVE_INTERVAL_LAPSED` (server sends Sequence lapsed=1), `KEEPALIVE_TERMINATE` (→ Terminate 20), `UNJUSTIFIED_KEEPALIVE_LAPSE`, `INVALID_FIELD_VALUE` |
| Retransmission | `RETRANSMIT_OUT_OF_RANGE`, `RETRANSMIT_COUNT_TOO_LARGE`, `RETRANSMIT_INVALID_COUNT`, `RETRANSMIT_MISSING_FIELD`, `INVALID_LAST_UUID` |
| Application fields | `INVALID_FIELD` (answered with BusinessReject naming the RefTagID): SenderID, ClOrdID, Location, PartyDetailsListReqID, SendingTimeEpoch, ManualOrderIndicator, Side, OrderQty, OrdType, TimeInForce, Price/StopPx by order type, ExpireDate for GTD, MinQty/DisplayQty ≤ OrderQty, OrderID on cancel/replace |
| Scenario expectations | `SEQUENCE_GAP_NOT_RECOVERED`, `RETRANSMIT_WRONG_RANGE`, `NOT_APPLIED_NOT_HANDLED`, `NO_KEEPALIVE_LAPSE_SEQUENCE`, `PREMATURE_KEEPALIVE_LAPSE`, `NO_TERMINATE_ON_SILENT_SERVER`, `TERMINATE_WITHOUT_LAPSE_SEQUENCE` |

## Compliance log format

One line per violation, appended to the file given by `--log` and echoed to stderr:

```
2026-12-14T13:17:11.348428Z ERROR rule=HMAC_SIGNATURE_INVALID login=NRM/TEST1 access_key=NRMACCESSKEY00000001 peer=127.0.0.1:56009 conn=2 scenario=- detail="Negotiate rejected: ..."
```

* time: UTC, microsecond resolution
* severity: `ERROR` (definite protocol violation) or `WARNING` (questionable behaviour, e.g. dropping
  TCP without Terminate)
* `login`: `Session/Firm`. Before authentication succeeds this is the login the client *claimed*;
  `-` if the client never sent one (e.g. garbage as its first bytes)
* `conn`: connection number, to correlate with the server's informational output on stdout

## Notes and limitations

* Message layouts come from the iLink 3 SBE schema `ilinkbinary.xml` (schema id 8, **version 5**).
  `src/schema_table.inc` is generated from it with `tools/gen_schema_table.py`; the message
  encoders/decoders in `src/messages.cpp` and `src/exec_reports.cpp` use the same offsets. Clients
  using a newer schema version are accepted as long as the root block is at least as long as in
  version 5 (SBE extension rules). To target another version, regenerate the table and review the
  hand-written offsets.
* Defaults that are configurable because they vary by environment: KeepAliveInterval accepted range
  (5000–60000 ms), clock skew tolerance (60 s), heartbeat grace (10 %), max retransmit MsgCount (2500).
* The NegotiationReject/EstablishmentReject and Terminate error codes follow CME's published code
  lists. CME does not publish RetransmitReject codes in the same way, so the server reuses the
  Terminate codes (13 InvalidUUID, 25 Other, …) for them.
* This is a protocol test tool, not a matching engine: orders are acknowledged/filled according to the
  scenario, there is no order book, market data, or risk logic.

## License

MIT. See [LICENSE](LICENSE).
