# IMAPipe integration patches

Base: rumqttc 0.25.1, upstream commit
`f1e9e8d558783f942993046679cdf3c8c3a3d36b`.
The fork preserves the upstream repository and Apache-2.0 licensing.

The MQTT 3.1.1 state machine can be driven through its existing packet interface
using an externally owned transport. IMAPipe does not use EventLoop reconnect or
clean/replay behavior. This patch keeps protocol state in MqttState and exposes
retained allocation, pending exchanges and manual acknowledgement selection.

Corrections in the same state machine:

- Correlate SUBACK/UNSUBACK with their request, including result count and granted
  QoS. Subscriptions, unsubscriptions, publications and releases share one packet
  identifier namespace. Generated identifiers skip pending requests.
- Track manual QoS 1/PUBREC boundaries, suppress duplicate QoS 2 application
  delivery, repeat the required PUBREC/PUBREL/PUBCOMP controls, and reject a PUBREL
  received before the application allowed PUBREC.
- Reject wrong-QoS acknowledgements without discarding the pending publication.
- Reject unsolicited PINGRESP and unsupported outgoing request variants.
- Validate explicit release bounds and do not count a repeated release twice.

The upstream PUBACK test previously acknowledged a QoS 2 publication with PUBACK;
its second publication is corrected to QoS 1. A new regression checks that the
wrong-QoS acknowledgement fails and leaves the QoS 2 exchange intact.

Validation is intentionally scoped: run rumqttc's library tests and
`tests/runtime_state.rs` with no default features, then IMAPipe's owned-peer and
isolated Mosquitto tests for both versions. No claim is made that the unused
reconnecting EventLoop or every optional transport has passed acceptance.
MQTT 5 state/codec integration and explicit session recovery remain separate work.

## MQTT 5 codec integration

The second increment enables AUTH in the top-level decoder and corrects its
binary/string lengths, multi-byte property length, and default short forms.
Every property decoder now receives an isolated exact-length section. Its one
parse loop enforces singleton/count bounds, preserves repeated identifiers, and
can record original property ordering alongside existing typed fields. No second
property parser was introduced. Control-property tails, canonical variable
integers, fixed-header flags, CONNACK flags and NUL strings are checked.

`Packet::read_frame_with_property_order` accepts an immutable frame from
Boundless mqtt5/wire.rs. The runtime_v5_writer round trips use this same
entry point. The unused mutable stream variant with order is retired.
The caller can retain ownership, then reclaim and erase authentication
bytes after dropping all borrowed decoded fields. Numeric reason conversions use
the existing library tables. The public typed property structs are unchanged.

Eight fixed-wire and boundary regressions are in `tests/runtime_v5_codec.rs`.
The Runtime receive adapter uses this decoder and preserves original property
order; MQTT 5 outgoing encoding/state and explicit recovery are still pending.

The existing inbound property-count guard reports the maximum and the first
excess identifier. Boundless's `src/protocols/mqtt/codec.rs::convert` uses
those fields for its MQTT 5 limit failure. The original codec integration
added the guard in `0c43556d` to bound one parse loop before it retains each
decoded property. Upstream 0.25.1 iterates the declared property length and
appends repeated values without a count guard. The fork keeps its existing
allocation cutoff and the order of structural checks. The independent AUTH
wire regression in `tests/runtime_v5_codec.rs` asserts the typed refusal and
keeps the separate writer refusal.

## Admission and header integration

Boundless uses the original outgoing subscription tables as the sole
correlation and result-count checkpoint. SUBACK in both editions and MQTT 5
UNSUBACK look up the ID before checking the result count. The count failure
keeps the original record and reports the expected and actual counts. Unknown
IDs and a SUBACK that grants QoS above the request keep their existing paths.
Upstream 0.25.1 does not compare these result counts in the incoming packet
handler. The state tests exercise a correlated short result for SUBACK in
both editions and for MQTT 5 UNSUBACK. Boundless maps the distinction in
`protocols/mqtt/state.rs` and `protocols/mqtt5/state.rs`.

`MqttState::initial_memory_bound` exposes a conservative allocation bound before
constructing state or opening a transport. Boundary tests compare it with actual
retained allocations. Boundless limits variable retained data separately.
It does not reserve this estimate against the Command before dispatch.

`FixedHeader::parse` exposes the existing MQTT 5 header validation and its length
fields so transport framing does not duplicate packet flag and QoS rules.

## MQTT 5 ordered sending

`Packet::write_with_property_order` sends the existing typed packet through one
shared property encoder. It consumes repeated values in order and rejects an
inconsistent property inventory before exposing a partial frame. CONNECT and its
Will have independent property order; no encoded frame is reparsed to reorder it.
The former per-structure property writers now delegate to this same encoder.
CONNECT preserves empty credential fields and binary passwords and correctly
appends to nonempty output buffers. DISCONNECT uses the correct remaining length
for both short forms and empty/nonempty property sections.

Validation: 73 library tests, 7 state regressions, 8 receive-codec regressions and
5 writer regressions passed. IMAPipe's 17 MQTT tests (including isolated Mosquitto)
passed after its outgoing codec was replaced with this library entry point.
MQTT 5 state integration and explicit recovery remain separate required work.

## MQTT 5 externally driven state

Boundless's receive queue owns the local acceptance of an inbound publication.
Upstream 0.25.1 handles first PUBLISH, its incoming state and any automatic
ACK in one call before returning it to client code. The standalone path still
uses that behavior. Boundless's `protocols/mqtt/state.rs` and
`protocols/mqtt5/state.rs` use a checked preparation for new QoS 1 and 2
deliveries. Preparation resolves aliases and proves native fit without making
an incoming ID acknowledgeable. MQTT 5 rechecks current fit and the write token
before committing. After the observation append, native commit makes the
original automatic control and duplicate state eligible. Dropping preparation
leaves the publication available for first acceptance on retransmission.
Existing duplicate processing and manual acknowledgement stay on their
current native routes. The state tests stage and drop a fresh QoS 2 publish,
then commit its replay and check the accepted state.

The v5 `MqttState` now owns publication, subscription and unsubscription packet
identifiers in one namespace; correlates acknowledgement kinds, subscription
counts and granted QoS; and preserves negative terminal outcomes without replay.
Incoming QoS 2 duplicates retain the manual acknowledgement boundary. The caller
may defer receive-credit release until the emitted acknowledgement has actually
been written, using a generation token that cannot clear a reused packet ID.
Topic aliases use bounded owned topic bytes, independent of the received frame.

Boundless mqtt5/state.rs sets the retained limit and configures receive
credit. The state accounts for publication properties and aliases.
The two unused next-transition estimates and their table growth helpers
are retired. runtime_v5_state checks retained growth and runtime_v5_clippy
checks the incoming packet box. Exhausted send capacity is an explicit error. The Runtime does not
use the reconnecting EventLoop or implicit replay helpers. Explicit session
recovery remains a separate required integration.

Validation: 73 library tests, 7 MQTT 3 state regressions, 8 MQTT 5 receive-codec
regressions, 5 MQTT 5 writer regressions and 7 MQTT 5 state/admission regressions
passed. All 17 Runtime MQTT tests passed, including isolated Mosquitto for both
versions, manual acknowledgement, negative QoS 2, frozen authentication,
reauthentication privacy, cancellation and resource release.

## Fixed certificate verification in the 0.103 TLS graph (#312)

Update the workspace lockfile's rustls-webpki 0.103.8 to 0.103.16 for
RUSTSEC-2026-0382. webpki requires aws-lc-rs 1.18; keep its minimum
1.18.0 and aws-lc-sys 0.44.0, removing the old native generator dependencies
that are no longer required. Retain other locked versions. No MQTT state,
codec, recovery or transport implementation changes. Regression coverage:
the rumqttc library and the runtime_state, runtime_v5_state, runtime_v5_codec
and runtime_v5_writer integration suites, plus Boundless's full MQTT module.

## Resolved incoming MQTT 5 topics (#167)

`MqttState::handle_incoming_packet` takes the caller's packet by mutable
reference. Its existing private PUBLISH handler resolves the connection's
Topic Alias before QoS handling; that resolved topic now stays in the caller's
packet even when a QoS 2 duplicate emits no `Event::Incoming`. The EventLoop,
framed reader and state tests use this same entry point. The alias table stays
private; no second resolver or owned-packet compatibility entry point is added.

Reason: Boundless previously obtained a resolved topic only from an Incoming
event, so an alias-only QoS 2 duplicate reached its program with an empty topic.
Regression: `runtime_v5_alias::incoming_packets_keep_the_resolved_topic_before_duplicate_suppression`
checks automatic and manual acknowledgement, alias-only duplicates and alias
reassignment on a duplicate. Boundless's independent-byte peer test
`issue_167_a_duplicate_named_by_its_alias_carries_the_topic` checks the actual
program-visible topic and the peer's PUBREC in both acknowledgement modes.

## Strict Clippy on Rust 1.97 (#320)

Reproduced on Boundless's pin `11ca1518d43f8ecc6fb84dbad3dca3c8cb6fe469`:
`52bf09b1fee92cf29edd007a5d78c335ffa70d2f` has the identical source tree and
only adds history-preservation merges. On macOS arm64 with Rust 1.97.0,
`cargo clippy -p rumqttc --lib --tests --locked --no-default-features -- -D warnings`
exited 101: 38 `result_large_err`, one `large_enum_variant`, ten
`incompatible_msrv`, two `derivable_impls`, and seven
`items_after_test_module` diagnostics. All 58 issue findings reproduced. Once these library diagnostics were fixed,
the same command exited 101 with three newly reached `unused_must_use`
warnings in `runtime_v5_state`: the tests ignored `resume_session` results.
They now assert successful recovery with `unwrap`, as the existing state
tests do, without changing production recovery or hiding an error.

Keep upstream's declared Rust 1.64.0 MSRV. Replace `is_some_and` with
`map_or(false, ...)`, bounded integer `div_ceil` with the same arithmetic
already used by the MQTT 5 allocation bound, and `let ... else` with `match`.
The ceiling expression cannot overflow: its input is a `u16` plus one.
Enum `Default` derives and `#[default]` are available since Rust 1.62.
No newer Rust feature is needed by this repair, so no MSRV increase is warranted.
The existing lockfile resolves newer upstream dependencies (including Tokio
1.48 requiring Rust 1.71); it is not a Rust 1.64 dependency fixture. This patch
preserves that graph and makes no claim of a complete locked build on 1.64.

Box the MQTT 5 `ClientError::{Request, TryRequest}` payloads, retaining the
complete rejected request, original error variant, display text and source.
Box `v5::Event::Incoming` and count its packet allocation in `retained_bytes`.
The queued packet, event order and duplicate suppression stay unchanged. Users
matching the payload use the box's reference or dereference it; the MQTT 5
manual-acknowledgement example and state regression are updated accordingly.
The two existing enum defaults are derived with the same default variants.
The seven reason-code conversions move before their test modules unchanged.
No lint suppression is added. Upstream HEAD
`e886a788935d1b78a666b45124b9036cd6d14002` was reviewed: it still uses the
inline MQTT 5 error/event payloads and manual enum defaults, and has no newer
repair to transplant for these findings. Existing fork code already uses boxed
packets for `ConnectionError::NotConnAck`.

The shared error conversions and direct client rejection sites are the error
representation boundary; `MqttState::handle_incoming_packet` is the single
MQTT 5 incoming-event construction point. The `runtime_v5_clippy` regressions
cover full/disconnected channel errors, synchronous and asynchronous clients,
invalid-topic rejection (including the existing bytes-API variant), full
request contents, and an incoming event's unchanged packet and accounted box.
Existing MQTT 3/5 state, codec, writer and alias regressions cover the other paths.

Validation after the repair on Rust 1.97.0, macOS arm64:

- `cargo clippy -p rumqttc --lib --tests --locked --no-default-features -- -D warnings`: exit 0 (the same command that exited 101 before the repair).
- `cargo test -p rumqttc --lib --test runtime_state --test runtime_v5_state --test runtime_v5_codec --test runtime_v5_writer --test runtime_v5_alias --test runtime_v5_clippy --locked --no-default-features`: exit 0; 113 passed, zero failed.
- `cargo check -p rumqttc --example async_manual_acks_v5 --locked --no-default-features`: exit 0.
- `cargo fmt -p rumqttc -- --check`: exit 0.

All compilation and tests used the shared build-slot wrapper with incremental
compilation disabled. The reconnecting broker/reliability integration suites
and optional TLS/websocket/proxy feature combinations were not exercised.

## Explicit recovery and unsent publication retirement

Upstream 0.25.1 clean returns pending requests to its event loop. Boundless
mqtt/state.rs and mqtt5/state.rs resume the same session explicitly and drain
take_publication_retirements even on resume failure. Only publications withdrawn
before transmission produce a packet ID here. The adapter preserves the original
dispatch error. The drain transfers its accounted Vec backing.

MQTT 5 §4.4 requires retransmitting outstanding QoS 1 and 2 publications on
session continuation. Expiry reduces the interval on the replay copy down to
zero. Discarding a transmitted QoS 1 packet instead would end the original
mqtt/publications.rs outcome with a synthetic timeout before PUBACK. Keep the
slot, clock, ordering, DUP flag and peer correlation through repeated loss.
There is no new timer, cancellation, close or business retry.

Both state library suites check unsent removal and drain backing.
qos1_replay_ages_only_the_clone_and_keeps_its_slot_until_puback covers
partial and complete expiry on repeated resume with and without a QoS 2
sibling. It observes replay at fixed offsets from the original send timestamp. runtime_v5_state checks
zero expiry through PUBACK and withdrawal before transmission.

## Bound retained variable MQTT backing inside state admission

Fixed protocol tables use the configured identifier domain. The optional
variable limit covers retained publication data, subscription QoS backing and,
for MQTT 5, aliases and deferred acknowledgement properties. Check at the
existing insertions and replacements before changing the state. A retained
alias-only publication includes its canonical replay topic. Replacement
credits only the value departing at that owner. Expose the maximum and attempted
size in the refusal. Upstream has no aggregate retained-byte admission.

Regression coverage in `runtime_state` and `runtime_v5_state` exercises
publication and subscription refusal, room released by acknowledgements,
canonical alias-only replay, alias replacement and deferred ACK admission
without changing the manual acknowledgement's identity.

## Explicit session resume and subscription correlation

Upstream rumqttc 0.25.1's v4 and v5 EventLoop call `clean` after a network
failure, moving outstanding publications into the reconnect queue and clearing
incoming QoS 2 state. A CONNACK without Session Present discards the pending
queue. Boundless supplies its own transport and calls `resume_session` only
for accepted protocol recovery or staging inherited QoS 2 releases. This keeps
the publication replay order and the inbound QoS checkpoint on a same-session
resume. MQTT 5 rebuilds its transport-specific acknowledgement tokens and
propagates any failure before the state is reused. Both versions clear
subscription correlation on reset. Their operation answers belong to their
original exchanges, so the reset returns only replay material in v4 and a
fallible unit result in v5.

Boundless callers: `src/protocols/{mqtt,mqtt5}/{state,resume}.rs` and initial
QoS 2 inheritance in MQTT 5. Fork regressions cover subscription retirement
in both runtime state suites, publication retirement and replay ordering,
and `pending_puback_is_rebuilt_and_old_transport_receipt_cannot_complete_it`.

## CONNECT property capacity

Boundless mqtt5/command.rs can append Receive Maximum, Maximum Packet Size,
Authentication Method and Authentication Data to 1,024 input properties.
The ordered encoder used by mqtt5/library.rs previously refused the expanded
list. Upstream 0.25.1 has no caller-ordered writer. Keep the typed writers'
bounds and allow 1,028 entries for CONNECT alone. The decoder is unchanged.
`ordered_connect_has_room_for_defaults_and_authentication` checks that limit
and refusal without partial output one entry above it.

## MQTT 5 Receive Maximum across transport replacement

Boundless src/protocols/mqtt5/state.rs serializes fresh PUBLISH preparation,
observation append and acceptance. Its resume path retains session decisions.
Upstream 0.25.1 clean has no such continuation or physical reply receipts.
Counting retained IDs here rejected legal new traffic and let retransmissions
skip the new limit. Charge each ID once per transport at acceptance, including
DUP, and refuse excess with InvalidState before changing state. Only a matching
terminal write clears that ID. The fourth fixed bitmap is in both memory bounds.
This changes neither outbound retry nor cancellation, timeout or close.

The library recovery tests probe the first DUP separately after a written
PUBREC and during stored PUBREC or PUBACK replay, plus undecided duplicates,
dropped append, stale receipts, refusal, ID reuse and a delayed old PUBCOMP.
runtime_v5_state covers synchronous completion, retained limits and initial fit.

## Check a publication before reserving durable session state

Boundless mqtt and mqtt5 State::stage must reject an unsupported QoS 2
publication before saving an identifier. Otherwise a storage failure can
end a healthy connection and mask a local refusal. Upstream sends through
the mutating outgoing_publish path and has no separate check for the
fork's retained memory, alias and send quota limits. Both states expose
that same read-only portion as check_outgoing_publish. The send still
checks live state and reports the same errors in the same order. No changes
to cancellation, timeout, retry or close. Reassess when upstream offers
separate validation and dispatch. Both outgoing_publish_check_precedes_any_exchange
tests exercise rejection, no state change and subsequent sending. Boundless
also tests the persistent writer with unavailable storage capacity.

## Retire inbound QoS 1 on an installed connection

The default upstream event loop has no Boundless handover point. The fork's
explicit resume preserves pending decisions and reconstructs deferred
acknowledgements, including PUBACK in MQTT 5. A broker can reuse an old ID
on the next transport. Replaying PUBACK or accepting an old decision there
could settle a different message. Boundless mqtt and mqtt5 resume workers
call retire_incoming_qos1 after installation and before replay or reads.
This opt-in step discards QoS 1 receipt state and MQTT 5 deferred PUBACKs
including automatic replies. It does not change the existing resume API,
retry, timeout, close, cancellation or error paths. Reassess if upstream
provides selective retirement. Both installed_resume_retires_only_inbound_qos1
tests check ID reuse and QoS 2 survival. MQTT 5 also checks the replay queue,
automatic and manual replies and a late completion token.

## Paired MQTT 3.1.1 CONNECT credentials

Boundless #2396 supplies either both login fields or neither. A JSON
pointer can select an empty string for either or both. Upstream 0.25.1
and e886a788 infer each flag from nonempty text, losing the distinction
and potentially sending a password without the User Name Flag. See
[rumqtt #1088](https://github.com/bytebeamio/rumqtt/issues/1088) and
[rumqtt #1083](https://github.com/bytebeamio/rumqtt/issues/1083).

Boundless mqtt/resume.rs uses Connect::encode_with_login_pair on the
first connection and every resume. It counts and writes both length
prefixes for Some(Login) and neither for None. The maximum check uses
the resulting packet size before allocation. The standard size, write
and read paths retain upstream's treatment of absent fields, including
username-only clients. No transport, timeout, close or retry path changes.
The paired_login_counts_empty_fields_before_the_packet_limit test checks
both flags, exact sizes, rejection and the Remaining Length width change.
Retire this when upstream can express the same pair on the wire.
