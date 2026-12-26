use super::mqttbytes::v5::{
    ConnAck, ConnectReturnCode, Disconnect, DisconnectReasonCode, Packet, PingReq, PubAck,
    PubAckReason, PubComp, PubCompReason, PubRec, PubRel, Publish, SubAck, Subscribe,
    SubscribeReasonCode, UnsubAck, Unsubscribe,
};
use super::mqttbytes::{self, Error as MqttError, QoS};
use crate::PublicationRetirement;
use std::sync::{
    atomic::{AtomicBool as RuntimeAtomicBool, Ordering as RuntimeOrdering},
    Arc as RuntimeArc,
};

use super::{Event, Incoming, Outgoing, Request};

use bytes::Bytes;
use fixedbitset::FixedBitSet;
use std::collections::{HashMap, VecDeque};
use std::{io, time::Instant};

/// Errors during state handling
#[derive(Debug, thiserror::Error)]
pub enum StateError {
    /// Variable backing retained by the MQTT state would exceed the selected limit.
    #[error("MQTT retained state would use {observed} bytes (limit {maximum})")]
    RetainedStateFull { maximum: usize, observed: usize },
    /// Io Error while state is passed to network
    #[error("Io error: {0:?}")]
    Io(#[from] io::Error),
    #[error("Conversion error {0:?}")]
    Coversion(#[from] core::num::TryFromIntError),
    /// Invalid state for a given operation
    #[error("Invalid state for a given operation")]
    InvalidState,
    /// No send quota or unused packet identifier remains.
    #[error("MQTT outgoing capacity is occupied")]
    OutgoingCapacity,
    /// Received a packet (ack) which isn't asked for
    #[error("Received unsolicited ack pkid: {0}")]
    Unsolicited(u16),
    /// A correlated subscription acknowledgement did not have one result per filter.
    #[error("Expected {expected} subscription results, received {actual}")]
    SubscriptionResultCount {
        /// Number of initial filters.
        expected: usize,
        /// Number of returned results.
        actual: usize,
    },
    /// Last pingreq isn't acked
    #[error("Last pingreq isn't acked")]
    AwaitPingResp,
    /// Received a wrong packet while waiting for another packet
    #[error("Received a wrong packet while waiting for another packet")]
    WrongPacket,
    #[error("Timeout while waiting to resolve collision")]
    CollisionTimeout,
    #[error("A Subscribe packet must contain atleast one filter")]
    EmptySubscription,
    #[error("Mqtt serialization/deserialization error: {0}")]
    Deserialization(MqttError),
    #[error(
        "Cannot use topic alias '{alias:?}'. It's greater than the broker's maximum of '{max:?}'."
    )]
    InvalidAlias { alias: u16, max: u16 },
    #[error(
        "Cannot send packet of size '{pkt_size:?}'. It's greater than the broker's maximum packet size of: '{max:?}'"
    )]
    OutgoingPacketTooLarge { pkt_size: u32, max: u32 },
    #[error(
        "Cannot receive packet of size '{pkt_size:?}'. It's greater than the client's maximum packet size of: '{max:?}'"
    )]
    IncomingPacketTooLarge { pkt_size: usize, max: usize },
    #[error("Server sent disconnect with reason `{reason_string:?}` and code '{reason_code:?}' ")]
    ServerDisconnect {
        reason_code: DisconnectReasonCode,
        reason_string: Option<String>,
    },
    #[error("Connection failed with reason '{reason:?}' ")]
    ConnFail { reason: ConnectReturnCode },
    #[error("Connection closed by peer abruptly")]
    ConnectionAborted,
}

impl From<mqttbytes::Error> for StateError {
    fn from(value: MqttError) -> Self {
        match value {
            MqttError::OutgoingPacketTooLarge { pkt_size, max } => {
                StateError::OutgoingPacketTooLarge { pkt_size, max }
            }
            e => StateError::Deserialization(e),
        }
    }
}

/// A fresh inbound delivery whose topic and native changes were checked.
pub struct IncomingPublish {
    id: u16,
    qos: QoS,
    alias: Option<(u16, Bytes)>,
    acknowledgement: Option<Packet>,
}

impl IncomingPublish {
    /// The eventual automatic acknowledgement, before native custody changes.
    pub fn acknowledgement(&self) -> Option<&Packet> {
        self.acknowledgement.as_ref()
    }
}

/// A native transaction held from final fit through queue acceptance.
pub struct PublishCommit<'a> {
    state: &'a mut MqttState,
    prepared: IncomingPublish,
    token: Option<u64>,
}

impl PublishCommit<'_> {
    /// Physical token to put on the already prepared automatic write.
    pub fn completion_token(&self) -> Option<u64> {
        self.token
    }

    /// Install the checked native changes after the application's append.
    pub fn accepted(self) -> Option<Packet> {
        let Self {
            state,
            prepared,
            token,
        } = self;
        let id = prepared.id as usize;
        if let Some((alias, topic)) = prepared.alias {
            state.topic_alises.insert(alias, topic);
        }
        state.received_on_transport.insert(id);
        match prepared.qos {
            QoS::AtLeastOnce => {
                state.incoming_ack.insert(id);
                if let Some(token) = token {
                    state.incoming_done.insert(id, token);
                }
                if prepared.acknowledgement.is_some() {
                    state
                        .events
                        .push_back(Event::Outgoing(Outgoing::PubAck(prepared.id)));
                }
            }
            QoS::ExactlyOnce => {
                state.incoming_pub.insert(id);
                state
                    .incoming_rec
                    .set(id, prepared.acknowledgement.is_none());
                if prepared.acknowledgement.is_some() {
                    state
                        .events
                        .push_back(Event::Outgoing(Outgoing::PubRec(prepared.id)));
                }
            }
            QoS::AtMostOnce => unreachable!("new QoS 1 or 2 publish"),
        }
        if let Some(token) = token {
            state.next_completion = token & !65535;
            state.incoming_write.insert(id, token);
            if state.defer_write_completion {
                let packet = prepared
                    .acknowledgement
                    .as_ref()
                    .expect("write token has a packet");
                state.completing_packets.insert(id, packet.clone());
            } else {
                state.acknowledgement_written(token);
            }
        }
        state.last_incoming = Instant::now();
        prepared.acknowledgement
    }
}

/// State of the mqtt connection.
// Design: Methods will just modify the state of the object without doing any network operations
// Design: All inflight queues are maintained in a pre initialized vec with index as packet id.
// This is done for 2 reasons
// Bad acks or out of order acks aren't O(n) causing cpu spikes
// Any missing acks from the broker are detected during the next recycled use of packet ids
#[derive(Debug, Clone)]
pub struct MqttState {
    retained_limit: usize,
    publication_retirements: Vec<PublicationRetirement>,
    transmission_flags: std::collections::BTreeMap<u16, RuntimeArc<RuntimeAtomicBool>>,
    /// Status of last ping
    pub await_pingresp: bool,
    /// Collision ping count. Collisions stop user requests
    /// which inturn trigger pings. Multiple pings without
    /// resolving collisions will result in error
    pub collision_ping_count: usize,
    /// Last incoming packet time
    last_incoming: Instant,
    /// Last outgoing packet time
    last_outgoing: Instant,
    /// Packet id of the last outgoing packet
    pub(crate) last_pkid: u16,
    /// Number of outgoing inflight publishes
    pub(crate) inflight: u16,
    /// Outgoing QoS 1, 2 publishes which aren't acked yet
    pub(crate) outgoing_pub: Vec<Option<Publish>>,
    publication_order: Vec<u64>,
    release_order: Vec<u64>,
    next_order: u64,
    /// Packet ids of released QoS 2 publishes
    pub(crate) outgoing_rel: FixedBitSet,
    /// Packet ids on incoming QoS 2 publishes
    pub(crate) incoming_pub: FixedBitSet,
    /// Last collision due to broker not acking in order
    pub collision: Option<Publish>,
    /// Buffered incoming packets
    pub events: VecDeque<Event>,
    /// Indicates if acknowledgements should be send immediately
    pub manual_acks: bool,
    /// Map of alias_id->topic
    topic_alises: HashMap<u16, Bytes>,
    /// `topic_alias_maximum` RECEIVED via connack packet
    pub broker_topic_alias_max: u16,
    /// Maximum number of allowed inflight QoS1 & QoS2 requests
    pub(crate) max_outgoing_inflight: u16,
    /// Upper limit on the maximum number of allowed inflight QoS1 & QoS2 requests
    max_outgoing_inflight_upper_limit: u16,
    // Session membership survives reconnect. Receive Maximum starts anew.
    received_on_transport: FixedBitSet,
    incoming_ack: FixedBitSet,
    incoming_rec: FixedBitSet,
    incoming_done: HashMap<usize, u64>,
    incoming_write: HashMap<usize, u64>,
    completing_packets: HashMap<usize, Packet>,
    resume_acks: VecDeque<usize>,
    next_completion: u64,
    outgoing_sub: HashMap<u16, Vec<QoS>>,
    outgoing_unsub: HashMap<u16, usize>,
    outgoing_aliases: HashMap<u16, Bytes>,
    receive_maximum: usize,
    receive_alias_maximum: u16,
    alias_bytes_maximum: usize,
    defer_write_completion: bool,
    resume_queue: VecDeque<u16>,
    resume_sent: FixedBitSet,
    outgoing_expiry_started: HashMap<u16, Instant>,
}

macro_rules! acknowledgement_properties_clone_bytes {
    ($packet:expr) => {
        $packet.properties.as_ref().map_or(0, |properties| {
            properties.reason_string.as_ref().map_or(0, String::len)
                + properties.user_properties.len() * std::mem::size_of::<(String, String)>()
                + properties
                    .user_properties
                    .iter()
                    .map(|(k, v)| k.len() + v.len())
                    .sum::<usize>()
        })
    };
}

impl MqttState {
    /// Limit variable protocol backing. Fixed tables use the selected packet-ID domain.
    pub fn with_retained_limit(mut self, maximum: usize) -> Self {
        self.retained_limit = maximum;
        self
    }

    fn fit_retained(&self, replaced: usize, added: usize) -> Result<(), StateError> {
        if self.retained_limit == usize::MAX {
            return Ok(());
        }
        let observed = self
            .variable_bytes()
            .saturating_sub(replaced)
            .saturating_add(added);
        if observed > self.retained_limit {
            return Err(StateError::RetainedStateFull {
                maximum: self.retained_limit,
                observed,
            });
        }
        Ok(())
    }

    fn variable_bytes(&self) -> usize {
        self.outgoing_pub
            .iter()
            .flatten()
            .chain(self.collision.iter())
            .map(Self::publication_memory_bound)
            .sum::<usize>()
            + self
                .outgoing_sub
                .values()
                .map(|qos| qos.capacity() * std::mem::size_of::<QoS>())
                .sum::<usize>()
            + self
                .topic_alises
                .values()
                .chain(self.outgoing_aliases.values())
                .map(Bytes::len)
                .sum::<usize>()
            + self
                .completing_packets
                .values()
                .map(Self::acknowledgement_memory)
                .sum::<usize>()
    }

    /// Creates new mqtt state. Same state should be used during a
    /// connection for persistent sessions while new state should
    /// instantiated for clean sessions
    pub fn new(max_inflight: u16, manual_acks: bool) -> Self {
        MqttState {
            retained_limit: usize::MAX,
            publication_retirements: Vec::new(),
            transmission_flags: Default::default(),
            await_pingresp: false,
            collision_ping_count: 0,
            last_incoming: Instant::now(),
            last_outgoing: Instant::now(),
            last_pkid: 0,
            inflight: 0,
            // index 0 is wasted as 0 is not a valid packet id
            outgoing_pub: vec![None; max_inflight as usize + 1],
            publication_order: vec![0; max_inflight as usize + 1],
            release_order: vec![0; max_inflight as usize + 1],
            next_order: 0,
            outgoing_rel: FixedBitSet::with_capacity(max_inflight as usize + 1),
            incoming_pub: FixedBitSet::with_capacity(u16::MAX as usize + 1),
            collision: None,
            // TODO: Optimize these sizes later
            events: VecDeque::with_capacity(100),
            manual_acks,
            topic_alises: HashMap::new(),
            // Set via CONNACK
            broker_topic_alias_max: 0,
            max_outgoing_inflight: max_inflight,
            max_outgoing_inflight_upper_limit: max_inflight,
            received_on_transport: FixedBitSet::with_capacity(65536),
            incoming_ack: FixedBitSet::with_capacity(65536),
            incoming_rec: FixedBitSet::with_capacity(65536),
            incoming_done: HashMap::new(),
            incoming_write: HashMap::new(),
            completing_packets: HashMap::new(),
            resume_acks: VecDeque::new(),
            next_completion: 0,
            outgoing_sub: HashMap::new(),
            outgoing_unsub: HashMap::new(),
            outgoing_aliases: HashMap::new(),
            receive_maximum: 65535,
            receive_alias_maximum: 0,
            alias_bytes_maximum: 16 * 1024 * 1024,
            defer_write_completion: false,
            resume_queue: VecDeque::new(),
            resume_sent: FixedBitSet::with_capacity(max_inflight as usize + 1),
            outgoing_expiry_started: HashMap::new(),
        }
    }

    /// Returns inflight outgoing packets and clears internal queues
    pub fn clean(&mut self) -> Vec<Request> {
        self.transmission_flags.clear();
        let mut pending = Vec::with_capacity(100);
        // remove and collect pending publishes
        for publish in self.outgoing_pub.iter_mut() {
            if let Some(publish) = publish.take() {
                let request = Request::Publish(publish);
                pending.push(request);
            }
        }

        // remove and collect pending releases
        for pkid in self.outgoing_rel.ones() {
            let request = Request::PubRel(PubRel::new(pkid as u16, None));
            pending.push(request);
        }
        self.outgoing_rel.clear();

        // remove packed ids of incoming qos2 publishes
        self.received_on_transport.clear();
        self.incoming_pub.clear();
        self.incoming_ack.clear();
        self.incoming_rec.clear();
        self.incoming_done.clear();
        self.incoming_write.clear();
        self.completing_packets.clear();
        self.resume_acks.clear();
        self.outgoing_sub.clear();
        self.outgoing_unsub.clear();
        self.topic_alises.clear();
        self.outgoing_aliases.clear();
        self.resume_queue.clear();
        self.resume_sent.clear();
        self.outgoing_expiry_started.clear();

        self.await_pingresp = false;
        self.collision_ping_count = 0;
        self.inflight = 0;
        pending
    }

    /// After installing a resumed connection and before sending or reading,
    /// discard inbound QoS 1 decisions and any deferred PUBACKs. The broker
    /// can reuse the identifiers for unrelated publications.
    pub fn retire_incoming_qos1(&mut self) {
        self.resume_acks
            .retain(|id| !self.incoming_ack.contains(*id));
        for id in self.incoming_ack.ones() {
            self.incoming_write.remove(&id);
            self.incoming_done.remove(&id);
            self.completing_packets.remove(&id);
        }
        self.incoming_ack.clear();
    }

    /// Begin recovery of the same verified broker session. Alias and quota
    /// negotiation is connection-local; QoS receive/replay state is not cleared.
    /// Track whether a controlled writer may have transmitted a publication.
    /// A cancelled request that never entered the writer must not be replayed.
    pub fn track_publish_transmission(&mut self, id: u16, flag: RuntimeArc<RuntimeAtomicBool>) {
        self.transmission_flags.insert(id, flag);
    }
    /// Drains passive removal observations without changing native exchange state.
    /// Drain after `resume_session`, including on error. Peer ACKs are not retirements.
    pub fn take_publication_retirements(&mut self) -> Vec<PublicationRetirement> {
        std::mem::take(&mut self.publication_retirements)
    }
    fn discard_unsent_publications(&mut self) {
        let unsent: Vec<_> = self
            .transmission_flags
            .iter()
            .filter_map(|(id, flag)| (!flag.load(RuntimeOrdering::Acquire)).then_some(*id))
            .collect();
        for id in unsent {
            if self
                .outgoing_pub
                .get_mut(id as usize)
                .and_then(Option::take)
                .is_some()
            {
                self.inflight -= 1;
                self.publication_retirements
                    .push(PublicationRetirement { packet_id: id });
            }
            self.transmission_flags.remove(&id);
        }
        self.transmission_flags.retain(|id, _| {
            self.outgoing_pub
                .get(*id as usize)
                .map_or(false, Option::is_some)
        });
    }
    fn next_send_order(&mut self) -> Result<u64, StateError> {
        self.next_order = self
            .next_order
            .checked_add(1)
            .ok_or(StateError::InvalidState)?;
        Ok(self.next_order)
    }
    fn ordered_publications(&self) -> Vec<u16> {
        let mut ids: Vec<_> = self.outgoing_pub.iter().flatten().map(|p| p.pkid).collect();
        ids.sort_by_key(|id| self.publication_order[*id as usize]);
        ids
    }
    fn ordered_releases(&self) -> Vec<u16> {
        let mut ids: Vec<_> = self.outgoing_rel.ones().map(|id| id as u16).collect();
        ids.sort_by_key(|id| self.release_order[*id as usize]);
        ids
    }
    pub fn resume_session(&mut self) -> Result<(), StateError> {
        self.received_on_transport.clear();
        self.discard_unsent_publications();
        self.outgoing_expiry_started.retain(|id, _| {
            self.outgoing_pub
                .get(*id as usize)
                .map_or(false, Option::is_some)
        });
        self.await_pingresp = false;
        self.collision_ping_count = 0;
        self.last_incoming = Instant::now();
        self.last_outgoing = Instant::now();
        self.events.clear();
        self.topic_alises.clear();
        self.outgoing_aliases.clear();
        self.broker_topic_alias_max = 0;
        self.max_outgoing_inflight = self.max_outgoing_inflight_upper_limit;
        self.resume_sent.clear();
        self.resume_queue.clear();
        // PUBREL order follows first PUBREC receipt; PUBLISH follows first send.
        self.resume_queue.extend(self.ordered_releases());
        self.resume_queue.extend(self.ordered_publications());
        self.resume_acks.clear();
        let mut acknowledgements: Vec<_> = self
            .completing_packets
            .keys()
            .map(|id| (*id, self.incoming_write.get(id).copied().unwrap_or(0)))
            .collect();
        acknowledgements.sort_by_key(|(_, token)| *token);
        for (id, _) in acknowledgements {
            if self.completing_packets.contains_key(&id) {
                // A new transport invalidates receipts from the old write task.
                let terminal = self.incoming_done.remove(&id).is_some();
                self.incoming_write.remove(&id);
                let token = self.mark_acknowledgement(id)?;
                if terminal {
                    self.incoming_done.insert(id, token);
                }
                self.resume_acks.push_back(id);
            }
        }
        self.outgoing_sub.clear();
        self.outgoing_unsub.clear();
        Ok(())
    }
    pub fn has_resumed_packet(&self) -> bool {
        !self.resume_acks.is_empty()
            || self.resume_queue.front().map_or(false, |id| {
                self.outgoing_rel.contains(*id as usize)
                    || self.resume_sent.count_ones(..) < self.max_outgoing_inflight as usize
            })
    }
    /// Emits at most one retransmission within this connection's negotiated
    /// Receive Maximum. Call after acknowledgements and while output has room.
    pub fn next_resumed_packet(&mut self) -> Option<Packet> {
        self.next_resumed_packet_at(Instant::now())
    }

    fn next_resumed_packet_at(&mut self, now: Instant) -> Option<Packet> {
        if let Some(id) = self.resume_acks.pop_front() {
            return self.completing_packets.get(&id).cloned();
        }
        while self.has_resumed_packet() {
            let id = self.resume_queue.pop_front()?;
            if self.outgoing_rel.contains(id as usize) {
                return Some(Packet::PubRel(PubRel::new(id, None)));
            }
            let mut publish = match self.outgoing_pub[id as usize].clone() {
                Some(publish) => publish,
                None => continue,
            };
            if let Some(properties) = &mut publish.properties {
                properties.topic_alias = None;
                if let Some(expiry) = &mut properties.message_expiry_interval {
                    let elapsed = self
                        .outgoing_expiry_started
                        .get(&id)
                        .map(|t| now.saturating_duration_since(*t).as_secs())
                        .unwrap_or(0);
                    // MQTT 5 §4.4 still requires retransmission at zero remaining lifetime.
                    *expiry = expiry.saturating_sub(elapsed.min(u64::from(u32::MAX)) as u32);
                }
            }
            publish.dup = true;
            self.resume_sent.insert(id as usize);
            return Some(Packet::Publish(publish));
        }
        None
    }

    pub fn inflight(&self) -> u16 {
        self.inflight
    }

    /// Consolidates handling of all outgoing mqtt packet logic. Returns a packet which should
    /// be put on to the network by the eventloop
    pub fn handle_outgoing_packet(
        &mut self,
        request: Request,
    ) -> Result<Option<Packet>, StateError> {
        let packet = match request {
            Request::Publish(publish) => self.outgoing_publish(publish)?,
            Request::PubRel(pubrel) => self.outgoing_pubrel(pubrel)?,
            Request::Subscribe(subscribe) => self.outgoing_subscribe(subscribe)?,
            Request::Unsubscribe(unsubscribe) => self.outgoing_unsubscribe(unsubscribe)?,
            Request::PingReq => self.outgoing_ping()?,
            Request::Disconnect => {
                self.outgoing_disconnect(DisconnectReasonCode::NormalDisconnection)?
            }
            Request::PubAck(puback) => self.outgoing_puback(puback)?,
            Request::PubRec(pubrec) => self.outgoing_pubrec(pubrec)?,
            _ => return Err(StateError::WrongPacket),
        };

        self.last_outgoing = Instant::now();
        Ok(packet)
    }

    /// Process one incoming packet through the session state. Resolves a PUBLISH
    /// topic in the caller's packet, including QoS 2 duplicates that emit no
    /// Incoming event. Returns any protocol acknowledgement to write.
    pub fn handle_incoming_packet(
        &mut self,
        packet: &mut Incoming,
    ) -> Result<Option<Packet>, StateError> {
        let duplicate = matches!(&*packet, Incoming::Publish(p) if p.qos == QoS::ExactlyOnce && self.incoming_pub.contains(p.pkid as usize));
        let event_index = self.events.len();

        let outgoing = match &mut *packet {
            Incoming::PingResp(_) => self.handle_incoming_pingresp()?,
            Incoming::Publish(publish) => self.handle_incoming_publish(publish)?,
            Incoming::SubAck(suback) => self.handle_incoming_suback(suback)?,
            Incoming::UnsubAck(unsuback) => self.handle_incoming_unsuback(unsuback)?,
            Incoming::PubAck(puback) => self.handle_incoming_puback(puback)?,
            Incoming::PubRec(pubrec) => self.handle_incoming_pubrec(pubrec)?,
            Incoming::PubRel(pubrel) => self.handle_incoming_pubrel(pubrel)?,
            Incoming::PubComp(pubcomp) => self.handle_incoming_pubcomp(pubcomp)?,
            Incoming::ConnAck(connack) => self.handle_incoming_connack(connack)?,
            Incoming::Disconnect(disconn) => self.handle_incoming_disconn(disconn)?,
            _ => {
                error!("Invalid incoming packet = {:?}", packet);
                return Err(StateError::WrongPacket);
            }
        };
        match &*packet {
            Incoming::PubAck(p) => {
                self.resume_sent.set(p.pkid as usize, false);
                self.outgoing_expiry_started.remove(&p.pkid);
            }
            Incoming::PubComp(p) => {
                self.resume_sent.set(p.pkid as usize, false);
                self.outgoing_expiry_started.remove(&p.pkid);
            }
            Incoming::PubRec(p) if u8::from(p.reason) >= 128 => {
                self.resume_sent.set(p.pkid as usize, false);
                self.outgoing_expiry_started.remove(&p.pkid);
            }
            _ => {}
        }

        if !duplicate {
            self.events
                .insert(event_index, Event::Incoming(Box::new(packet.clone())));
        }
        self.transmission_flags.retain(|id, _| {
            self.outgoing_pub
                .get(*id as usize)
                .map_or(false, Option::is_some)
        });
        self.last_incoming = Instant::now();
        Ok(outgoing)
    }

    pub fn handle_protocol_error(&mut self) -> Result<Option<Packet>, StateError> {
        // send DISCONNECT packet with REASON_CODE 0x82
        self.outgoing_disconnect(DisconnectReasonCode::ProtocolError)
    }

    fn handle_incoming_suback(
        &mut self,
        suback: &mut SubAck,
    ) -> Result<Option<Packet>, StateError> {
        let requested = self
            .outgoing_sub
            .get(&suback.pkid)
            .ok_or(StateError::Unsolicited(suback.pkid))?;
        Self::subscription_result_count(requested.len(), suback.return_codes.len())?;
        if requested
            .iter()
            .zip(&suback.return_codes)
            .any(|(q, c)| matches!(c, SubscribeReasonCode::Success(v) if *v as u8 > *q as u8))
        {
            return Err(StateError::WrongPacket);
        }
        self.outgoing_sub.remove(&suback.pkid);
        Ok(None)
    }

    fn handle_incoming_unsuback(
        &mut self,
        unsuback: &mut UnsubAck,
    ) -> Result<Option<Packet>, StateError> {
        let expected = *self
            .outgoing_unsub
            .get(&unsuback.pkid)
            .ok_or(StateError::Unsolicited(unsuback.pkid))?;
        Self::subscription_result_count(expected, unsuback.reasons.len())?;
        self.outgoing_unsub.remove(&unsuback.pkid);
        Ok(None)
    }

    fn subscription_result_count(expected: usize, actual: usize) -> Result<(), StateError> {
        if expected != actual {
            return Err(StateError::SubscriptionResultCount { expected, actual });
        }
        Ok(())
    }

    fn handle_incoming_connack(
        &mut self,
        connack: &mut ConnAck,
    ) -> Result<Option<Packet>, StateError> {
        if connack.code != ConnectReturnCode::Success {
            return Err(StateError::ConnFail {
                reason: connack.code,
            });
        }

        if let Some(props) = &connack.properties {
            if let Some(topic_alias_max) = props.topic_alias_max {
                self.broker_topic_alias_max = topic_alias_max
            }

            if let Some(max_inflight) = props.receive_max {
                self.max_outgoing_inflight =
                    max_inflight.min(self.max_outgoing_inflight_upper_limit);
                // FIXME: Maybe resize the pubrec and pubrel queues here
                // to save some space.
            }
        }
        Ok(None)
    }

    fn handle_incoming_disconn(
        &mut self,
        disconn: &mut Disconnect,
    ) -> Result<Option<Packet>, StateError> {
        let reason_code = disconn.reason_code;
        let reason_string = if let Some(props) = &disconn.properties {
            props.reason_string.clone()
        } else {
            None
        };
        Err(StateError::ServerDisconnect {
            reason_code,
            reason_string,
        })
    }

    /// Prepare first acceptance without making this packet acknowledgeable.
    /// QoS 0 and duplicates of accepted publications use ordinary handling.
    pub fn prepare_incoming_publish(
        &self,
        publish: &mut Publish,
    ) -> Result<Option<IncomingPublish>, StateError> {
        let id = publish.pkid as usize;
        if publish.qos == QoS::AtMostOnce
            || self.incoming_pub.contains(id)
            || self.incoming_ack.contains(id)
        {
            return Ok(None);
        }
        let mut insert = None;
        if let Some(alias) = publish.properties.as_ref().and_then(|p| p.topic_alias) {
            if alias == 0 || alias > self.receive_alias_maximum {
                return Err(StateError::InvalidAlias {
                    alias,
                    max: self.receive_alias_maximum,
                });
            }
            if publish.topic.is_empty() {
                publish.topic = self
                    .topic_alises
                    .get(&alias)
                    .cloned()
                    .ok_or(StateError::InvalidState)?;
            } else {
                Self::check_alias(
                    &self.topic_alises,
                    alias,
                    &publish.topic,
                    self.alias_bytes_maximum,
                )?;
                self.fit_retained(
                    self.topic_alises.get(&alias).map_or(0, Bytes::len),
                    publish.topic.len(),
                )?;
                insert = Some((alias, Bytes::copy_from_slice(&publish.topic)));
            }
        }
        if id == 0 || publish.topic.is_empty() || std::str::from_utf8(&publish.topic).is_err() {
            return Err(StateError::WrongPacket);
        }
        self.check_receive_credit(id)?;
        let acknowledgement = if self.manual_acks {
            None
        } else if publish.qos == QoS::AtLeastOnce {
            Some(Packet::PubAck(PubAck::new(publish.pkid, None)))
        } else {
            Some(Packet::PubRec(PubRec::new(publish.pkid, None)))
        };
        Ok(Some(IncomingPublish {
            id: publish.pkid,
            qos: publish.qos,
            alias: insert,
            acknowledgement,
        }))
    }

    /// Finish fit against current shared backing and reserve the native state
    /// through a synchronous acceptance, with no state change on refusal.
    pub fn prepare_publish_commit(
        &mut self,
        prepared: IncomingPublish,
    ) -> Result<PublishCommit<'_>, StateError> {
        if let Some((alias, topic)) = &prepared.alias {
            self.fit_retained(
                self.topic_alises.get(alias).map_or(0, Bytes::len),
                topic.len(),
            )?;
        }
        let token = if matches!(prepared.acknowledgement, Some(Packet::PubAck(_)))
            || (self.defer_write_completion && prepared.acknowledgement.is_some())
        {
            Some(
                self.next_completion
                    .checked_add(65536)
                    .ok_or(StateError::InvalidState)?
                    | u64::from(prepared.id),
            )
        } else {
            None
        };
        Ok(PublishCommit {
            state: self,
            prepared,
            token,
        })
    }

    fn check_receive_credit(&self, id: usize) -> Result<(), StateError> {
        if !self.received_on_transport.contains(id)
            && self.received_on_transport.count_ones(..) >= self.receive_maximum
        {
            return Err(StateError::InvalidState);
        }
        Ok(())
    }

    /// Results in a publish notification in all the QoS cases. Replys with an ack
    /// in case of QoS1 and Replys rec in case of QoS while also storing the message
    fn handle_incoming_publish(
        &mut self,
        publish: &mut Publish,
    ) -> Result<Option<Packet>, StateError> {
        if let Some(prepared) = self.prepare_incoming_publish(publish)? {
            return Ok(self.prepare_publish_commit(prepared)?.accepted());
        }
        let id = publish.pkid as usize;
        if publish.qos != QoS::AtMostOnce {
            self.check_receive_credit(id)?;
        }
        let alias = publish.properties.as_ref().and_then(|p| p.topic_alias);
        if let Some(alias) = alias {
            if alias == 0 || alias > self.receive_alias_maximum {
                return Err(StateError::InvalidAlias {
                    alias,
                    max: self.receive_alias_maximum,
                });
            }
            if publish.topic.is_empty() {
                publish.topic = self
                    .topic_alises
                    .get(&alias)
                    .cloned()
                    .ok_or(StateError::InvalidState)?;
            } else {
                self.fit_retained(
                    self.topic_alises.get(&alias).map_or(0, Bytes::len),
                    publish.topic.len(),
                )?;
                Self::insert_alias(
                    &mut self.topic_alises,
                    alias,
                    Bytes::copy_from_slice(&publish.topic),
                    self.alias_bytes_maximum,
                )?;
            }
        }
        if publish.topic.is_empty() || std::str::from_utf8(&publish.topic).is_err() {
            return Err(StateError::WrongPacket);
        }
        if publish.qos == QoS::AtMostOnce {
            return Ok(None);
        }
        if id == 0 {
            return Err(StateError::WrongPacket);
        }
        if let Some(packet) = self.completing_packets.get(&id).filter(|_| publish.dup) {
            let consistent = matches!(
                (publish.qos, packet),
                (QoS::AtLeastOnce, Packet::PubAck(_)) | (QoS::ExactlyOnce, Packet::PubRec(_))
            );
            if consistent {
                self.received_on_transport.insert(id);
                return Ok(Some(packet.clone()));
            }
            return Err(StateError::WrongPacket);
        }
        match publish.qos {
            QoS::AtMostOnce => Ok(None),
            QoS::AtLeastOnce => {
                if self.incoming_pub.contains(id)
                    || (self.incoming_ack.contains(id) && !publish.dup)
                {
                    return Err(StateError::WrongPacket);
                }
                self.received_on_transport.insert(id);
                self.incoming_ack.insert(id);
                if !self.manual_acks && !self.incoming_done.contains_key(&id) {
                    return self.outgoing_puback(PubAck::new(publish.pkid, None));
                }
                Ok(None)
            }
            QoS::ExactlyOnce => {
                if self.incoming_ack.contains(id) {
                    return Err(StateError::WrongPacket);
                }
                if self.incoming_pub.contains(id) {
                    if !publish.dup || self.incoming_done.contains_key(&id) {
                        return Err(StateError::WrongPacket);
                    }
                    self.received_on_transport.insert(id);
                    if self.incoming_rec.contains(id) {
                        return Ok(None);
                    }
                    return self.outgoing_pubrec(PubRec::new(publish.pkid, None));
                }
                self.received_on_transport.insert(id);
                self.incoming_pub.insert(id);
                self.incoming_rec.insert(id);
                if !self.manual_acks {
                    return self.outgoing_pubrec(PubRec::new(publish.pkid, None));
                }
                Ok(None)
            }
        }
    }

    fn handle_incoming_puback(&mut self, puback: &PubAck) -> Result<Option<Packet>, StateError> {
        let publish = self
            .outgoing_pub
            .get_mut(puback.pkid as usize)
            .ok_or(StateError::Unsolicited(puback.pkid))?;

        if !publish
            .as_ref()
            .map_or(false, |p| p.qos == QoS::AtLeastOnce)
        {
            error!("Unsolicited puback packet: {:?}", puback.pkid);
            return Err(StateError::Unsolicited(puback.pkid));
        }

        publish.take();
        self.inflight -= 1;

        if puback.reason != PubAckReason::Success
            && puback.reason != PubAckReason::NoMatchingSubscribers
        {
            warn!(
                "PubAck Pkid = {:?}, reason: {:?}",
                puback.pkid, puback.reason
            );
            return Ok(None);
        }

        if let Some(publish) = self.check_collision(puback.pkid) {
            self.publication_order[publish.pkid as usize] = self.next_send_order()?;
            self.outgoing_pub[publish.pkid as usize] = Some(publish.clone());
            self.inflight += 1;

            let pkid = publish.pkid;
            let event = Event::Outgoing(Outgoing::Publish(pkid));
            self.events.push_back(event);
            self.collision_ping_count = 0;

            return Ok(Some(Packet::Publish(publish)));
        }

        Ok(None)
    }

    fn handle_incoming_pubrec(&mut self, pubrec: &PubRec) -> Result<Option<Packet>, StateError> {
        let id = pubrec.pkid as usize;
        let reason = u8::from(pubrec.reason);
        if self.outgoing_rel.contains(id) {
            if reason >= 128 {
                return Err(StateError::WrongPacket);
            }
            return Ok(Some(Packet::PubRel(PubRel::new(pubrec.pkid, None))));
        }
        let slot = self
            .outgoing_pub
            .get_mut(id)
            .ok_or(StateError::Unsolicited(pubrec.pkid))?;
        if !slot.as_ref().map_or(false, |p| p.qos == QoS::ExactlyOnce) {
            return Err(StateError::Unsolicited(pubrec.pkid));
        }
        slot.take();
        if reason >= 128 {
            self.inflight -= 1;
            return Ok(None);
        }
        self.release_order[id] = self.next_send_order()?;
        self.outgoing_rel.insert(id);
        self.events
            .push_back(Event::Outgoing(Outgoing::PubRel(pubrec.pkid)));
        Ok(Some(Packet::PubRel(PubRel::new(pubrec.pkid, None))))
    }

    fn handle_incoming_pubrel(&mut self, pubrel: &PubRel) -> Result<Option<Packet>, StateError> {
        let id = pubrel.pkid as usize;
        if id == 0 || self.incoming_rec.contains(id) || self.incoming_ack.contains(id) {
            return Err(StateError::WrongPacket);
        }
        let known = self.incoming_pub.contains(id);
        if known {
            let token = self.mark_completing(id)?;
            if self.defer_write_completion {
                self.completing_packets
                    .insert(id, Packet::PubComp(PubComp::new(pubrel.pkid, None)));
            }
            if !self.defer_write_completion {
                self.acknowledgement_written(token);
            }
        }
        let mut packet = PubComp::new(pubrel.pkid, None);
        if !known {
            packet.reason = PubCompReason::PacketIdentifierNotFound;
        }
        self.events
            .push_back(Event::Outgoing(Outgoing::PubComp(pubrel.pkid)));
        Ok(Some(Packet::PubComp(packet)))
    }

    fn handle_incoming_pubcomp(&mut self, pubcomp: &PubComp) -> Result<Option<Packet>, StateError> {
        if !self.outgoing_rel.contains(pubcomp.pkid as usize) {
            return Err(StateError::Unsolicited(pubcomp.pkid));
        }
        let outgoing = self.check_collision(pubcomp.pkid).map(|publish| {
            let pkid = publish.pkid;
            let event = Event::Outgoing(Outgoing::Publish(pkid));
            self.events.push_back(event);
            self.collision_ping_count = 0;

            Packet::Publish(publish)
        });

        if !self.outgoing_rel.contains(pubcomp.pkid as usize) {
            error!("Unsolicited pubcomp packet: {:?}", pubcomp.pkid);
            return Err(StateError::Unsolicited(pubcomp.pkid));
        }
        self.outgoing_rel.set(pubcomp.pkid as usize, false);

        self.inflight -= 1;
        if pubcomp.reason != PubCompReason::Success {
            warn!(
                "PubComp Pkid = {:?}, reason: {:?}",
                pubcomp.pkid, pubcomp.reason
            );
            return Ok(None);
        }

        Ok(outgoing)
    }

    fn handle_incoming_pingresp(&mut self) -> Result<Option<Packet>, StateError> {
        if !self.await_pingresp {
            return Err(StateError::WrongPacket);
        }
        self.await_pingresp = false;
        Ok(None)
    }

    /// Check outgoing publication limits and alias use without assigning an
    /// identifier or changing state. Sending rechecks these conditions and
    /// validates the packet identifier against the live exchanges.
    pub fn check_outgoing_publish(&self, publish: &Publish) -> Result<(), StateError> {
        if let Some(alias) = publish.properties.as_ref().and_then(|p| p.topic_alias) {
            if alias == 0 || alias > self.broker_topic_alias_max {
                return Err(StateError::InvalidAlias {
                    alias,
                    max: self.broker_topic_alias_max,
                });
            }
            if publish.topic.is_empty() && !self.outgoing_aliases.contains_key(&alias) {
                return Err(StateError::InvalidState);
            }
        }
        if let Some(alias) = publish.properties.as_ref().and_then(|p| p.topic_alias) {
            if !publish.topic.is_empty() {
                Self::check_alias(
                    &self.outgoing_aliases,
                    alias,
                    &publish.topic,
                    self.alias_bytes_maximum,
                )?;
            }
        }
        if publish.qos != QoS::AtMostOnce && self.inflight >= self.max_outgoing_inflight {
            return Err(StateError::OutgoingCapacity);
        }

        let alias = publish.properties.as_ref().and_then(|p| p.topic_alias);
        let collision = publish.qos != QoS::AtMostOnce
            && publish.pkid != 0
            && self
                .outgoing_pub
                .get(usize::from(publish.pkid))
                .is_some_and(Option::is_some);
        let retained = if publish.qos == QoS::AtMostOnce {
            0
        } else if collision {
            Self::publication_memory_bound(publish)
        } else {
            Self::publication_clone_bytes(publish)
                + if publish.topic.is_empty() {
                    alias
                        .and_then(|id| self.outgoing_aliases.get(&id))
                        .map_or(0, Bytes::len)
                } else {
                    0
                }
        };
        let (replaced, alias_bytes) = if collision {
            (
                self.collision
                    .as_ref()
                    .map_or(0, Self::publication_memory_bound),
                0,
            )
        } else if let Some(id) = alias.filter(|_| !publish.topic.is_empty()) {
            (
                self.outgoing_aliases.get(&id).map_or(0, Bytes::len),
                publish.topic.len(),
            )
        } else {
            (0, 0)
        };
        if retained != 0 || alias_bytes != 0 {
            self.fit_retained(replaced, retained + alias_bytes)?;
        }
        Ok(())
    }

    /// Adds next packet identifier to QoS 1 and 2 publish packets and returns
    /// it buy wrapping publish in packet
    fn outgoing_publish(&mut self, mut publish: Publish) -> Result<Option<Packet>, StateError> {
        self.check_outgoing_publish(&publish)?;
        if publish.qos != QoS::AtMostOnce {
            if publish.pkid == 0 {
                publish.pkid = self.next_available_packet_id()?;
            }

            let pkid = publish.pkid;
            if self.outgoing_rel.contains(pkid as usize)
                || self.outgoing_sub.contains_key(&pkid)
                || self.outgoing_unsub.contains_key(&pkid)
            {
                return Err(StateError::InvalidState);
            }
            if self
                .outgoing_pub
                .get(publish.pkid as usize)
                .ok_or(StateError::Unsolicited(publish.pkid))?
                .is_some()
            {
                info!("Collision on packet id = {:?}", publish.pkid);
                self.collision = Some(publish);
                let event = Event::Outgoing(Outgoing::AwaitAck(pkid));
                self.events.push_back(event);
                return Ok(None);
            }

            // if there is an existing publish at this pkid, this implies that broker hasn't acked this
            // packet yet. This error is possible only when broker isn't acking sequentially
            let mut retained = publish.clone();
            if retained.topic.is_empty() {
                let alias = retained
                    .properties
                    .as_ref()
                    .and_then(|p| p.topic_alias)
                    .ok_or(StateError::InvalidState)?;
                retained.topic = self
                    .outgoing_aliases
                    .get(&alias)
                    .ok_or(StateError::InvalidState)?
                    .clone();
            }
            if retained
                .properties
                .as_ref()
                .and_then(|p| p.message_expiry_interval)
                .is_some()
            {
                self.outgoing_expiry_started.insert(pkid, Instant::now());
            }
            self.publication_order[pkid as usize] = self.next_send_order()?;
            self.outgoing_pub[pkid as usize] = Some(retained);
            self.inflight += 1;
        };

        debug!(
            "Publish. Topic = {}, Pkid = {:?}, Payload Size = {:?}",
            String::from_utf8_lossy(&publish.topic),
            publish.pkid,
            publish.payload.len()
        );

        let pkid = publish.pkid;

        if let Some(alias) = publish.properties.as_ref().and_then(|p| p.topic_alias) {
            if !publish.topic.is_empty() {
                self.outgoing_aliases
                    .insert(alias, Bytes::copy_from_slice(&publish.topic));
            }
        }

        let event = Event::Outgoing(Outgoing::Publish(pkid));
        self.events.push_back(event);

        Ok(Some(Packet::Publish(publish)))
    }

    fn outgoing_pubrel(&mut self, pubrel: PubRel) -> Result<Option<Packet>, StateError> {
        let pubrel = self.save_pubrel(pubrel)?;

        debug!("Pubrel. Pkid = {}", pubrel.pkid);

        let event = Event::Outgoing(Outgoing::PubRel(pubrel.pkid));
        self.events.push_back(event);

        Ok(Some(Packet::PubRel(PubRel::new(pubrel.pkid, None))))
    }

    fn outgoing_puback(&mut self, puback: PubAck) -> Result<Option<Packet>, StateError> {
        let id = puback.pkid as usize;
        if id == 0 || !self.incoming_ack.contains(id) || self.incoming_done.contains_key(&id) {
            return Err(StateError::Unsolicited(puback.pkid));
        }
        if self.defer_write_completion {
            self.fit_retained(
                self.completing_packets
                    .get(&id)
                    .map_or(0, Self::acknowledgement_memory),
                acknowledgement_properties_clone_bytes!(puback),
            )?;
        }
        let token = self.mark_completing(id)?;
        if self.defer_write_completion {
            self.completing_packets
                .insert(id, Packet::PubAck(puback.clone()));
        }
        if !self.defer_write_completion {
            self.acknowledgement_written(token);
        }
        self.events
            .push_back(Event::Outgoing(Outgoing::PubAck(puback.pkid)));
        Ok(Some(Packet::PubAck(puback)))
    }

    fn outgoing_pubrec(&mut self, pubrec: PubRec) -> Result<Option<Packet>, StateError> {
        let id = pubrec.pkid as usize;
        if id == 0 || !self.incoming_pub.contains(id) || self.incoming_done.contains_key(&id) {
            return Err(StateError::Unsolicited(pubrec.pkid));
        }
        if self.defer_write_completion {
            self.fit_retained(
                self.completing_packets
                    .get(&id)
                    .map_or(0, Self::acknowledgement_memory),
                acknowledgement_properties_clone_bytes!(pubrec),
            )?;
        }
        self.incoming_rec.set(id, false);
        if self.defer_write_completion {
            self.mark_acknowledgement(id)?;
            self.completing_packets
                .insert(id, Packet::PubRec(pubrec.clone()));
        }
        if u8::from(pubrec.reason) >= 128 {
            let token = self.mark_completing(id)?;
            if self.defer_write_completion {
                self.completing_packets
                    .insert(id, Packet::PubRec(pubrec.clone()));
            }
            if !self.defer_write_completion {
                self.acknowledgement_written(token);
            }
        }
        self.events
            .push_back(Event::Outgoing(Outgoing::PubRec(pubrec.pkid)));
        Ok(Some(Packet::PubRec(pubrec)))
    }

    /// check when the last control packet/pingreq packet is received and return
    /// the status which tells if keep alive time has exceeded
    /// NOTE: status will be checked for zero keepalive times also
    fn outgoing_ping(&mut self) -> Result<Option<Packet>, StateError> {
        let elapsed_in = self.last_incoming.elapsed();
        let elapsed_out = self.last_outgoing.elapsed();

        if self.collision.is_some() {
            self.collision_ping_count += 1;
            if self.collision_ping_count >= 2 {
                return Err(StateError::CollisionTimeout);
            }
        }

        // raise error if last ping didn't receive ack
        if self.await_pingresp {
            return Err(StateError::AwaitPingResp);
        }

        self.await_pingresp = true;

        debug!(
            "Pingreq, last incoming packet before {:?}, last outgoing request before {:?}",
            elapsed_in, elapsed_out,
        );

        let event = Event::Outgoing(Outgoing::PingReq);
        self.events.push_back(event);

        Ok(Some(Packet::PingReq(PingReq)))
    }

    fn outgoing_subscribe(
        &mut self,
        mut subscription: Subscribe,
    ) -> Result<Option<Packet>, StateError> {
        if subscription.filters.is_empty() {
            return Err(StateError::EmptySubscription);
        }
        self.fit_retained(0, subscription.filters.len() * std::mem::size_of::<QoS>())?;
        let id = self.next_available_packet_id()?;
        subscription.pkid = id;
        self.outgoing_sub
            .insert(id, subscription.filters.iter().map(|f| f.qos).collect());
        self.events
            .push_back(Event::Outgoing(Outgoing::Subscribe(id)));
        Ok(Some(Packet::Subscribe(subscription)))
    }

    fn outgoing_unsubscribe(
        &mut self,
        mut unsub: Unsubscribe,
    ) -> Result<Option<Packet>, StateError> {
        if unsub.filters.is_empty() {
            return Err(StateError::EmptySubscription);
        }
        let id = self.next_available_packet_id()?;
        unsub.pkid = id;
        self.outgoing_unsub.insert(id, unsub.filters.len());
        self.events
            .push_back(Event::Outgoing(Outgoing::Unsubscribe(id)));
        Ok(Some(Packet::Unsubscribe(unsub)))
    }

    fn outgoing_disconnect(
        &mut self,
        reason: DisconnectReasonCode,
    ) -> Result<Option<Packet>, StateError> {
        debug!("Disconnect with {:?}", reason);
        let event = Event::Outgoing(Outgoing::Disconnect);
        self.events.push_back(event);

        Ok(Some(Packet::Disconnect(Disconnect::new(reason))))
    }

    fn check_collision(&mut self, pkid: u16) -> Option<Publish> {
        if let Some(publish) = &self.collision {
            if publish.pkid == pkid {
                return self.collision.take();
            }
        }

        None
    }

    fn save_pubrel(&mut self, mut pubrel: PubRel) -> Result<PubRel, StateError> {
        let pubrel = match pubrel.pkid {
            // consider PacketIdentifier(0) as uninitialized packets
            0 => {
                pubrel.pkid = self.next_pkid();
                pubrel
            }
            _ => pubrel,
        };

        let id = pubrel.pkid as usize;
        if id == 0 || id >= self.outgoing_pub.len() || self.outgoing_pub[id].is_some() {
            return Err(StateError::InvalidState);
        }
        if !self.outgoing_rel.contains(id) {
            self.release_order[id] = self.next_send_order()?;
            self.outgoing_rel.insert(id);
            self.inflight += 1;
        }
        Ok(pubrel)
    }

    /// http://stackoverflow.com/questions/11115364/mqtt-messageid-practical-implementation
    /// Packet ids are incremented till maximum set inflight messages and reset to 1 after that.
    ///
    fn next_pkid(&mut self) -> u16 {
        let next_pkid = self.last_pkid + 1;

        // When next packet id is at the edge of inflight queue,
        // set await flag. This instructs eventloop to stop
        // processing requests until all the inflight publishes
        // are acked
        if next_pkid == self.max_outgoing_inflight {
            self.last_pkid = 0;
            return next_pkid;
        }

        self.last_pkid = next_pkid;
        next_pkid
    }
}

impl MqttState {
    pub fn initial_memory_bound(maximum: u16) -> usize {
        let slots = maximum as usize + 1;
        std::mem::size_of::<Self>()
            + (slots + 7) / 8
            + 64
            + slots * (std::mem::size_of::<Option<Publish>>() + 2 * std::mem::size_of::<u64>())
            + (slots + 7) / 8
            + 256
            + 4 * (8192 + 64)
            + 100 * std::mem::size_of::<Event>()
    }
    pub fn pending(&self) -> bool {
        self.inflight != 0 || !self.outgoing_sub.is_empty() || !self.outgoing_unsub.is_empty()
    }
    pub fn incoming_inflight(&self) -> usize {
        self.incoming_ack.count_ones(..) + self.incoming_pub.count_ones(..)
    }
    pub fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + (self.publication_order.capacity() + self.release_order.capacity())
                * std::mem::size_of::<u64>()
            + self.transmission_flags.len() * 128
            + self.publication_retirements.capacity() * std::mem::size_of::<PublicationRetirement>()
            + self.resume_acks.capacity() * std::mem::size_of::<usize>()
            + self.completing_packets.capacity() * (128 + std::mem::size_of::<Packet>())
            + self
                .completing_packets
                .values()
                .map(Self::acknowledgement_memory)
                .sum::<usize>()
            + self.resume_queue.capacity() * std::mem::size_of::<u16>()
            + std::mem::size_of_val(self.resume_sent.as_slice())
            + self.outgoing_expiry_started.capacity() * (64 + std::mem::size_of::<Instant>())
            + self.outgoing_pub.capacity() * std::mem::size_of::<Option<Publish>>()
            + self
                .outgoing_pub
                .iter()
                .flatten()
                .map(Self::publication_memory_bound)
                .sum::<usize>()
            + [
                &self.outgoing_rel,
                &self.received_on_transport,
                &self.incoming_pub,
                &self.incoming_ack,
                &self.incoming_rec,
            ]
            .iter()
            .map(|s| std::mem::size_of_val(s.as_slice()))
            .sum::<usize>()
            + self
                .outgoing_sub
                .values()
                .map(|v| v.capacity() * std::mem::size_of::<QoS>())
                .sum::<usize>()
            + (self.outgoing_sub.capacity()
                + self.outgoing_unsub.capacity()
                + self.incoming_write.capacity()
                + self.incoming_done.capacity()
                + self.topic_alises.capacity()
                + self.outgoing_aliases.capacity())
                * 128
            + self
                .topic_alises
                .values()
                .chain(self.outgoing_aliases.values())
                .map(|v| v.len())
                .sum::<usize>()
            + self.events.capacity() * std::mem::size_of::<Event>()
            // Incoming packet storage moved out of the event queue into boxes.
            + self.events.iter().filter(|event| matches!(event, Event::Incoming(_))).count()
                * std::mem::size_of::<Incoming>()
    }
    fn acknowledgement_memory(packet: &Packet) -> usize {
        macro_rules! properties {
            ($p:expr) => {
                $p.properties.as_ref().map_or(0, |p| {
                    p.reason_string.as_ref().map_or(0, String::capacity)
                        + p.user_properties.capacity() * std::mem::size_of::<(String, String)>()
                        + p.user_properties
                            .iter()
                            .map(|(k, v)| k.capacity() + v.capacity())
                            .sum::<usize>()
                })
            };
        }
        match packet {
            Packet::PubAck(p) => properties!(p),
            Packet::PubRec(p) => properties!(p),
            Packet::PubComp(p) => properties!(p),
            _ => 0,
        }
    }
    /// Conservative owned heap estimate; property containers can exceed wire size.
    pub fn publication_memory_bound(p: &Publish) -> usize {
        p.topic.len()
            + p.payload.len()
            + p.properties.as_ref().map_or(0, |v| {
                v.response_topic.as_ref().map_or(0, String::capacity)
                    + v.content_type.as_ref().map_or(0, String::capacity)
                    + v.correlation_data.as_ref().map_or(0, Bytes::len)
                    + v.user_properties.capacity() * std::mem::size_of::<(String, String)>()
                    + v.user_properties
                        .iter()
                        .map(|(k, v)| k.capacity() + v.capacity())
                        .sum::<usize>()
                    + v.subscription_identifiers.capacity() * std::mem::size_of::<usize>()
            })
    }
    fn publication_clone_bytes(p: &Publish) -> usize {
        p.topic.len()
            + p.payload.len()
            + p.properties.as_ref().map_or(0, |properties| {
                properties.response_topic.as_ref().map_or(0, String::len)
                    + properties.content_type.as_ref().map_or(0, String::len)
                    + properties.correlation_data.as_ref().map_or(0, Bytes::len)
                    + properties.user_properties.len() * std::mem::size_of::<(String, String)>()
                    + properties
                        .user_properties
                        .iter()
                        .map(|(k, v)| k.len() + v.len())
                        .sum::<usize>()
                    + properties.subscription_identifiers.len() * std::mem::size_of::<usize>()
            })
    }
    /// A caller may reject this bound before changing protocol state. Estimates
    /// include hash-table growth, not just the bytes represented on the wire.
    pub fn outgoing_memory_bound(&self, request: &Request) -> usize {
        let extra = match request {
            Request::Publish(p) => {
                Self::publication_memory_bound(p)
                    + p.properties
                        .as_ref()
                        .and_then(|v| v.topic_alias)
                        .filter(|_| !p.topic.is_empty())
                        .map_or(0, |id| {
                            p.topic.len() + Self::map_growth(&self.outgoing_aliases, &id)
                        })
            }
            Request::Subscribe(p) => {
                p.filters.len() * std::mem::size_of::<QoS>()
                    + Self::map_insert_growth(&self.outgoing_sub)
            }
            Request::Unsubscribe(_) => Self::map_insert_growth(&self.outgoing_unsub),
            Request::PubAck(p) => {
                Self::map_growth(&self.incoming_done, &(p.pkid as usize))
                    + Self::map_growth(&self.incoming_write, &(p.pkid as usize))
                    + Self::map_growth(&self.completing_packets, &(p.pkid as usize))
                    + Self::acknowledgement_memory(&Packet::PubAck(p.clone()))
            }
            Request::PubRec(p) => {
                Self::map_growth(&self.incoming_done, &(p.pkid as usize))
                    + Self::map_growth(&self.incoming_write, &(p.pkid as usize))
                    + Self::map_growth(&self.completing_packets, &(p.pkid as usize))
                    + Self::acknowledgement_memory(&Packet::PubRec(p.clone()))
            }
            _ => 0,
        };
        self.retained_bytes()
            .saturating_add(extra)
            .saturating_add(1024)
    }
    pub fn incoming_memory_bound(&self, packet: &Packet) -> usize {
        let extra = match packet {
            Packet::Publish(p) => {
                let alias = p
                    .properties
                    .as_ref()
                    .and_then(|v| v.topic_alias)
                    .filter(|_| !p.topic.is_empty())
                    .map_or(0, |id| {
                        p.topic.len() + Self::map_growth(&self.topic_alises, &id)
                    });
                alias
                    + Self::map_growth(&self.incoming_done, &(p.pkid as usize))
                    + Self::map_growth(&self.incoming_write, &(p.pkid as usize))
                    + Self::map_growth(&self.completing_packets, &(p.pkid as usize))
            }
            Packet::PubRel(p) => {
                Self::map_growth(&self.incoming_done, &(p.pkid as usize))
                    + Self::map_growth(&self.incoming_write, &(p.pkid as usize))
                    + Self::map_growth(&self.completing_packets, &(p.pkid as usize))
            }
            _ => 0,
        };
        self.retained_bytes()
            .saturating_add(extra)
            .saturating_add(1024)
    }
    fn map_growth<K: Eq + std::hash::Hash, V>(map: &HashMap<K, V>, key: &K) -> usize {
        if map.contains_key(key) {
            0
        } else {
            Self::map_insert_growth(map)
        }
    }
    fn map_insert_growth<K, V>(map: &HashMap<K, V>) -> usize {
        if map.len() < map.capacity() {
            0
        } else {
            map.capacity().saturating_add(4).saturating_mul(256)
        }
    }
    pub fn configure_receive(
        &mut self,
        maximum: u16,
        aliases: u16,
        alias_bytes: usize,
        defer_write_completion: bool,
    ) -> Result<(), StateError> {
        if maximum == 0 || alias_bytes == 0 || self.incoming_inflight() != 0 {
            return Err(StateError::InvalidState);
        }
        self.receive_maximum = maximum as usize;
        self.receive_alias_maximum = aliases;
        self.alias_bytes_maximum = alias_bytes;
        self.defer_write_completion = defer_write_completion;
        Ok(())
    }
    pub fn next_available_packet_id(&mut self) -> Result<u16, StateError> {
        for _ in 0..self.max_outgoing_inflight_upper_limit {
            self.last_pkid = if self.last_pkid >= self.max_outgoing_inflight_upper_limit {
                1
            } else {
                self.last_pkid + 1
            };
            let id = self.last_pkid;
            if self.outgoing_pub[id as usize].is_none()
                && !self.outgoing_rel.contains(id as usize)
                && !self.outgoing_sub.contains_key(&id)
                && !self.outgoing_unsub.contains_key(&id)
            {
                if id == self.max_outgoing_inflight_upper_limit {
                    self.last_pkid = 0;
                }
                return Ok(id);
            }
        }
        Err(StateError::OutgoingCapacity)
    }
    pub fn acknowledgement_kind(&self, id: u16) -> Result<u8, StateError> {
        let id = id as usize;
        if !self.manual_acks || self.incoming_done.contains_key(&id) {
            return Err(StateError::InvalidState);
        }
        if self.incoming_ack.contains(id) {
            Ok(4)
        } else if self.incoming_rec.contains(id) {
            Ok(5)
        } else {
            Err(StateError::Unsolicited(id as u16))
        }
    }
    fn mark_acknowledgement(&mut self, id: usize) -> Result<u64, StateError> {
        if let Some(token) = self.incoming_write.get(&id) {
            return Ok(*token);
        }
        self.next_completion = self
            .next_completion
            .checked_add(65536)
            .ok_or(StateError::InvalidState)?;
        let token = self.next_completion | id as u64;
        self.incoming_write.insert(id, token);
        Ok(token)
    }
    fn mark_completing(&mut self, id: usize) -> Result<u64, StateError> {
        if !self.incoming_done.contains_key(&id) {
            // PUBCOMP owns a new physical write; a late PUBREC write cannot settle it.
            self.incoming_write.remove(&id);
        }
        let token = self.mark_acknowledgement(id)?;
        self.incoming_done.insert(id, token);
        Ok(token)
    }
    /// Physical write tokens remain distinct from reusable MQTT packet identifiers.
    pub fn completion_token(&self, packet: &Packet) -> Option<u64> {
        let id = match packet {
            Packet::PubAck(p) => p.pkid,
            Packet::PubRec(p) => p.pkid,
            Packet::PubComp(p) => p.pkid,
            _ => return None,
        };
        self.incoming_write.get(&(id as usize)).copied()
    }
    pub fn acknowledgement_written(&mut self, token: u64) {
        let id = (token & 65535) as usize;
        if self.incoming_write.get(&id) == Some(&token) {
            self.incoming_write.remove(&id);
            self.completing_packets.remove(&id);
            if self.incoming_done.get(&id) == Some(&token) {
                self.incoming_done.remove(&id);
                self.received_on_transport.set(id, false);
                self.incoming_ack.set(id, false);
                self.incoming_pub.set(id, false);
                self.incoming_rec.set(id, false);
            }
        }
    }
    fn insert_alias(
        map: &mut HashMap<u16, Bytes>,
        alias: u16,
        topic: Bytes,
        maximum: usize,
    ) -> Result<(), StateError> {
        Self::check_alias(map, alias, &topic, maximum)?;
        map.insert(alias, topic);
        Ok(())
    }
    fn check_alias(
        map: &HashMap<u16, Bytes>,
        alias: u16,
        topic: &Bytes,
        maximum: usize,
    ) -> Result<(), StateError> {
        let bytes = map
            .iter()
            .filter(|(id, _)| **id != alias)
            .map(|(_, value)| value.len())
            .sum::<usize>();
        if bytes.saturating_add(topic.len()) > maximum {
            return Err(StateError::InvalidState);
        }
        Ok(())
    }
}

#[cfg(test)]
mod test {
    use super::mqttbytes::v5::*;
    use super::mqttbytes::*;
    use super::{Event, Incoming, Outgoing, Request};
    use super::{MqttState, StateError};

    #[test]
    fn outgoing_publish_check_precedes_any_exchange() {
        let publish = build_outgoing_publish(QoS::ExactlyOnce);
        let mut mqtt = build_mqttstate().with_retained_limit(0);
        assert!(mqtt.check_outgoing_publish(&publish).is_err());
        assert!(mqtt.outgoing_publish(publish.clone()).is_err());
        assert_eq!(mqtt.last_pkid, 0);
        assert!(mqtt.events.is_empty());
        let mut mqtt = build_mqttstate();
        mqtt.check_outgoing_publish(&publish).unwrap();
        assert_eq!(mqtt.inflight, 0);
        assert!(mqtt.events.is_empty());
        assert!(mqtt.outgoing_publish(publish).unwrap().is_some());
    }

    fn build_outgoing_publish(qos: QoS) -> Publish {
        let topic = "hello/world".to_owned();
        let payload = vec![1, 2, 3];

        let mut publish = Publish::new(topic, QoS::AtLeastOnce, payload, None);
        publish.qos = qos;
        publish
    }

    fn build_incoming_publish(qos: QoS, pkid: u16) -> Publish {
        let topic = "hello/world".to_owned();
        let payload = vec![1, 2, 3];

        let mut publish = Publish::new(topic, QoS::AtLeastOnce, payload, None);
        publish.pkid = pkid;
        publish.qos = qos;
        publish
    }

    #[test]
    fn correlated_suback_length_keeps_the_outstanding_subscription() {
        let mut mqtt = build_mqttstate();
        mqtt.outgoing_sub
            .insert(3, vec![QoS::AtLeastOnce, QoS::AtLeastOnce]);
        let mut ack = SubAck {
            pkid: 3,
            return_codes: vec![SubscribeReasonCode::Failure],
            properties: None,
        };
        assert!(matches!(
            mqtt.handle_incoming_suback(&mut ack),
            Err(StateError::SubscriptionResultCount {
                expected: 2,
                actual: 1
            })
        ));
        assert!(mqtt.outgoing_sub.contains_key(&3));
    }

    #[test]
    fn correlated_unsuback_length_keeps_the_outstanding_unsubscription() {
        let mut mqtt = build_mqttstate();
        mqtt.outgoing_unsub.insert(3, 2);
        let mut ack = UnsubAck {
            pkid: 3,
            reasons: vec![UnsubAckReason::Success],
            properties: None,
        };
        assert!(matches!(
            mqtt.handle_incoming_unsuback(&mut ack),
            Err(StateError::SubscriptionResultCount {
                expected: 2,
                actual: 1
            })
        ));
        assert_eq!(mqtt.outgoing_unsub.get(&3), Some(&2));
    }

    #[test]
    fn new_publication_is_only_in_native_custody_after_acceptance() {
        let mut mqtt = build_mqttstate();
        mqtt.manual_acks = true;
        let mut publish = build_incoming_publish(QoS::ExactlyOnce, 7);
        let staged = mqtt
            .prepare_incoming_publish(&mut publish)
            .unwrap()
            .unwrap();
        assert!(!mqtt.incoming_pub.contains(7));
        assert!(!mqtt.incoming_rec.contains(7));
        drop(staged);
        let staged = mqtt
            .prepare_incoming_publish(&mut publish)
            .unwrap()
            .unwrap();
        mqtt.prepare_publish_commit(staged).unwrap().accepted();
        assert!(mqtt.incoming_pub.contains(7));
        assert!(mqtt.incoming_rec.contains(7));
    }

    fn build_mqttstate() -> MqttState {
        MqttState::new(u16::MAX, false)
    }

    #[test]
    fn next_pkid_increments_as_expected() {
        let mut mqtt = build_mqttstate();

        for i in 1..=100 {
            let pkid = mqtt.next_pkid();

            // loops between 0-99. % 100 == 0 implies border
            let expected = i % 100;
            if expected == 0 {
                break;
            }

            assert_eq!(expected, pkid);
        }
    }

    #[test]
    fn outgoing_publish_should_set_pkid_and_add_publish_to_queue() {
        let mut mqtt = build_mqttstate();

        // QoS0 Publish
        let publish = build_outgoing_publish(QoS::AtMostOnce);

        // QoS 0 publish shouldn't be saved in queue
        mqtt.outgoing_publish(publish).unwrap();
        assert_eq!(mqtt.last_pkid, 0);
        assert_eq!(mqtt.inflight, 0);

        // QoS1 Publish
        let publish = build_outgoing_publish(QoS::AtLeastOnce);

        // Packet id should be set and publish should be saved in queue
        mqtt.outgoing_publish(publish.clone()).unwrap();
        assert_eq!(mqtt.last_pkid, 1);
        assert_eq!(mqtt.inflight, 1);

        // Packet id should be incremented and publish should be saved in queue
        mqtt.outgoing_publish(publish).unwrap();
        assert_eq!(mqtt.last_pkid, 2);
        assert_eq!(mqtt.inflight, 2);

        // QoS1 Publish
        let publish = build_outgoing_publish(QoS::ExactlyOnce);

        // Packet id should be set and publish should be saved in queue
        mqtt.outgoing_publish(publish.clone()).unwrap();
        assert_eq!(mqtt.last_pkid, 3);
        assert_eq!(mqtt.inflight, 3);

        // Packet id should be incremented and publish should be saved in queue
        mqtt.outgoing_publish(publish).unwrap();
        assert_eq!(mqtt.last_pkid, 4);
        assert_eq!(mqtt.inflight, 4);
    }

    #[test]
    fn outgoing_publish_with_max_inflight_is_ok() {
        let mut mqtt = MqttState::new(2, false);

        // QoS2 publish
        let publish = build_outgoing_publish(QoS::ExactlyOnce);

        mqtt.outgoing_publish(publish.clone()).unwrap();
        assert_eq!(mqtt.last_pkid, 1);
        assert_eq!(mqtt.inflight, 1);

        // Packet id should be set back down to 0, since we hit the limit
        mqtt.outgoing_publish(publish.clone()).unwrap();
        assert_eq!(mqtt.last_pkid, 0);
        assert_eq!(mqtt.inflight, 2);

        // Capacity is an explicit refusal; the state must not retain/replay it.
        assert!(matches!(
            mqtt.outgoing_publish(publish.clone()),
            Err(StateError::OutgoingCapacity)
        ));
        assert_eq!(mqtt.inflight, 2);
        assert!(mqtt.collision.is_none());
        for id in [1, 2] {
            mqtt.handle_incoming_pubrec(&PubRec::new(id, None)).unwrap();
            mqtt.handle_incoming_pubcomp(&PubComp::new(id, None))
                .unwrap();
        }
        assert_eq!(mqtt.inflight, 0);
        mqtt.outgoing_publish(publish).unwrap();
        assert_eq!(mqtt.inflight, 1);
    }

    #[test]
    fn incoming_publish_should_be_added_to_queue_correctly() {
        let mut mqtt = build_mqttstate();

        // QoS0, 1, 2 Publishes
        let mut publish1 = build_incoming_publish(QoS::AtMostOnce, 1);
        let mut publish2 = build_incoming_publish(QoS::AtLeastOnce, 2);
        let mut publish3 = build_incoming_publish(QoS::ExactlyOnce, 3);

        mqtt.handle_incoming_publish(&mut publish1).unwrap();
        mqtt.handle_incoming_publish(&mut publish2).unwrap();
        mqtt.handle_incoming_publish(&mut publish3).unwrap();

        // only qos2 publish should be add to queue
        assert!(mqtt.incoming_pub.contains(3));
    }

    #[test]
    fn incoming_publish_should_be_acked() {
        let mut mqtt = build_mqttstate();

        // QoS0, 1, 2 Publishes
        let mut publish1 = build_incoming_publish(QoS::AtMostOnce, 1);
        let mut publish2 = build_incoming_publish(QoS::AtLeastOnce, 2);
        let mut publish3 = build_incoming_publish(QoS::ExactlyOnce, 3);

        mqtt.handle_incoming_publish(&mut publish1).unwrap();
        mqtt.handle_incoming_publish(&mut publish2).unwrap();
        mqtt.handle_incoming_publish(&mut publish3).unwrap();

        if let Event::Outgoing(Outgoing::PubAck(pkid)) = mqtt.events[0] {
            assert_eq!(pkid, 2);
        } else {
            panic!("missing puback");
        }

        if let Event::Outgoing(Outgoing::PubRec(pkid)) = mqtt.events[1] {
            assert_eq!(pkid, 3);
        } else {
            panic!("missing PubRec");
        }
    }

    #[test]
    fn incoming_publish_should_not_be_acked_with_manual_acks() {
        let mut mqtt = build_mqttstate();
        mqtt.manual_acks = true;

        // QoS0, 1, 2 Publishes
        let mut publish1 = build_incoming_publish(QoS::AtMostOnce, 1);
        let mut publish2 = build_incoming_publish(QoS::AtLeastOnce, 2);
        let mut publish3 = build_incoming_publish(QoS::ExactlyOnce, 3);

        mqtt.handle_incoming_publish(&mut publish1).unwrap();
        mqtt.handle_incoming_publish(&mut publish2).unwrap();
        mqtt.handle_incoming_publish(&mut publish3).unwrap();

        assert!(mqtt.incoming_pub.contains(3));
        assert!(mqtt.events.is_empty());
    }

    #[test]
    fn incoming_qos2_publish_should_send_rec_to_network_and_publish_to_user() {
        let mut mqtt = build_mqttstate();
        let mut publish = build_incoming_publish(QoS::ExactlyOnce, 1);

        match mqtt.handle_incoming_publish(&mut publish).unwrap().unwrap() {
            Packet::PubRec(pubrec) => assert_eq!(pubrec.pkid, 1),
            packet => panic!("Invalid network request: {:?}", packet),
        }
    }

    #[test]
    fn incoming_puback_should_remove_correct_publish_from_queue() {
        let mut mqtt = build_mqttstate();

        let publish1 = build_outgoing_publish(QoS::AtLeastOnce);
        let publish2 = build_outgoing_publish(QoS::AtLeastOnce);

        mqtt.outgoing_publish(publish1).unwrap();
        mqtt.outgoing_publish(publish2).unwrap();
        assert_eq!(mqtt.inflight, 2);

        mqtt.handle_incoming_puback(&PubAck::new(1, None)).unwrap();
        assert_eq!(mqtt.inflight, 1);

        mqtt.handle_incoming_puback(&PubAck::new(2, None)).unwrap();
        assert_eq!(mqtt.inflight, 0);

        assert!(mqtt.outgoing_pub[1].is_none());
        assert!(mqtt.outgoing_pub[2].is_none());
    }

    #[test]
    fn incoming_puback_with_pkid_greater_than_max_inflight_should_be_handled_gracefully() {
        let mut mqtt = build_mqttstate();

        let got = mqtt
            .handle_incoming_puback(&PubAck::new(101, None))
            .unwrap_err();

        match got {
            StateError::Unsolicited(pkid) => assert_eq!(pkid, 101),
            e => panic!("Unexpected error: {}", e),
        }
    }

    #[test]
    fn incoming_pubrec_should_release_publish_from_queue_and_add_relid_to_rel_queue() {
        let mut mqtt = build_mqttstate();

        let publish1 = build_outgoing_publish(QoS::AtLeastOnce);
        let publish2 = build_outgoing_publish(QoS::ExactlyOnce);

        let _publish_out = mqtt.outgoing_publish(publish1);
        let _publish_out = mqtt.outgoing_publish(publish2);

        mqtt.handle_incoming_pubrec(&PubRec::new(2, None)).unwrap();
        assert_eq!(mqtt.inflight, 2);

        // check if the remaining element's pkid is 1
        let backup = mqtt.outgoing_pub[1].clone();
        assert_eq!(backup.unwrap().pkid, 1);

        // check if the qos2 element's release pkid is 2
        assert!(mqtt.outgoing_rel.contains(2));
    }

    #[test]
    fn incoming_pubrec_should_send_release_to_network_and_nothing_to_user() {
        let mut mqtt = build_mqttstate();

        let publish = build_outgoing_publish(QoS::ExactlyOnce);
        match mqtt.outgoing_publish(publish).unwrap().unwrap() {
            Packet::Publish(publish) => assert_eq!(publish.pkid, 1),
            packet => panic!("Invalid network request: {:?}", packet),
        }

        match mqtt
            .handle_incoming_pubrec(&PubRec::new(1, None))
            .unwrap()
            .unwrap()
        {
            Packet::PubRel(pubrel) => assert_eq!(pubrel.pkid, 1),
            packet => panic!("Invalid network request: {:?}", packet),
        }
    }

    #[test]
    fn incoming_pubrel_should_send_comp_to_network_and_nothing_to_user() {
        let mut mqtt = build_mqttstate();
        let mut publish = build_incoming_publish(QoS::ExactlyOnce, 1);

        match mqtt.handle_incoming_publish(&mut publish).unwrap().unwrap() {
            Packet::PubRec(pubrec) => assert_eq!(pubrec.pkid, 1),
            packet => panic!("Invalid network request: {:?}", packet),
        }

        match mqtt
            .handle_incoming_pubrel(&PubRel::new(1, None))
            .unwrap()
            .unwrap()
        {
            Packet::PubComp(pubcomp) => assert_eq!(pubcomp.pkid, 1),
            packet => panic!("Invalid network request: {:?}", packet),
        }
    }

    #[test]
    fn incoming_pubcomp_should_release_correct_pkid_from_release_queue() {
        let mut mqtt = build_mqttstate();
        let publish = build_outgoing_publish(QoS::ExactlyOnce);

        mqtt.outgoing_publish(publish).unwrap();
        mqtt.handle_incoming_pubrec(&PubRec::new(1, None)).unwrap();

        mqtt.handle_incoming_pubcomp(&PubComp::new(1, None))
            .unwrap();
        assert_eq!(mqtt.inflight, 0);
    }

    #[test]
    fn outgoing_ping_handle_should_throw_errors_for_no_pingresp() {
        let mut mqtt = build_mqttstate();
        mqtt.outgoing_ping().unwrap();

        // network activity other than pingresp
        let publish = build_outgoing_publish(QoS::AtLeastOnce);
        mqtt.handle_outgoing_packet(Request::Publish(publish))
            .unwrap();
        mqtt.handle_incoming_packet(&mut Incoming::PubAck(PubAck::new(1, None)))
            .unwrap();

        // should throw error because we didn't get pingresp for previous ping
        match mqtt.outgoing_ping() {
            Ok(_) => panic!("Should throw pingresp await error"),
            Err(StateError::AwaitPingResp) => (),
            Err(e) => panic!("Should throw pingresp await error. Error = {:?}", e),
        }
    }

    #[test]
    fn outgoing_ping_handle_should_succeed_if_pingresp_is_received() {
        let mut mqtt = build_mqttstate();

        // should ping
        mqtt.outgoing_ping().unwrap();
        mqtt.handle_incoming_packet(&mut Incoming::PingResp(PingResp))
            .unwrap();

        // should ping
        mqtt.outgoing_ping().unwrap();
    }
}

#[cfg(test)]
mod recovery_correctness_tests {
    use super::*;
    use crate::v5::mqttbytes::v5::{PubRecProperties, PubRecReason};

    fn inbound(id: u16, qos: QoS) -> Publish {
        let mut p = Publish::new("in", qos, "body", None);
        p.pkid = id;
        p
    }
    fn window(maximum: u16) -> MqttState {
        let mut s = MqttState::new(10, true);
        s.configure_receive(maximum, 1, 100, true).unwrap();
        s
    }
    fn blocked(s: &mut MqttState, id: u16) {
        let mut p = inbound(id, QoS::AtLeastOnce);
        let before = s.incoming_inflight();
        assert!(matches!(
            s.prepare_incoming_publish(&mut p),
            Err(StateError::InvalidState)
        ));
        assert!(matches!(
            s.handle_incoming_publish(&mut p),
            Err(StateError::InvalidState)
        ));
        assert_eq!(before, s.incoming_inflight());
        assert!(!s.received_on_transport.contains(id as usize));
    }
    fn admit(s: &mut MqttState, id: u16) {
        let mut p = inbound(id, QoS::AtLeastOnce);
        let prepared = s.prepare_incoming_publish(&mut p).unwrap().unwrap();
        s.prepare_publish_commit(prepared).unwrap().accepted();
        assert!(s.incoming_ack.contains(id as usize));
    }
    fn complete(s: &mut MqttState, packet: &Packet) {
        s.acknowledgement_written(s.completion_token(packet).unwrap());
    }
    #[test]
    fn installed_resume_retires_only_inbound_qos1() {
        for manual in [false, true] {
            let mut s = MqttState::new(10, manual);
            s.configure_receive(10, 1, 100, true).unwrap();
            let mut p = inbound(7, QoS::AtLeastOnce);
            let automatic = s.handle_incoming_publish(&mut p).unwrap();
            let ack = automatic
                .unwrap_or_else(|| s.outgoing_puback(PubAck::new(7, None)).unwrap().unwrap());
            let old = s.completion_token(&ack).unwrap();
            let mut other = inbound(8, QoS::ExactlyOnce);
            let rec = s
                .handle_incoming_publish(&mut other)
                .unwrap()
                .unwrap_or_else(|| s.outgoing_pubrec(PubRec::new(8, None)).unwrap().unwrap());
            if manual {
                admit(&mut s, 9);
            }
            s.resume_session().unwrap();
            s.retire_incoming_qos1();
            assert_eq!(s.next_resumed_packet(), Some(rec));
            assert!(s.next_resumed_packet().is_none());
            assert_eq!(s.incoming_inflight(), 1);
            p.dup = true;
            let prepared = s.prepare_incoming_publish(&mut p).unwrap().unwrap();
            let commit = s.prepare_publish_commit(prepared).unwrap();
            commit.accepted();
            s.acknowledgement_written(old);
            assert_eq!(s.incoming_inflight(), 2);
            assert_eq!(s.acknowledgement_kind(7).is_ok(), manual);
        }
    }

    #[test]
    fn first_dup_charges_both_written_and_stored_replies() {
        for (qos, written) in [
            (QoS::ExactlyOnce, true),
            (QoS::ExactlyOnce, false),
            (QoS::AtLeastOnce, false),
        ] {
            for retransmit in [false, true] {
                let mut s = window(1);
                let mut a = inbound(7, qos);
                s.handle_incoming_publish(&mut a).unwrap();
                let reply = if qos == QoS::ExactlyOnce {
                    s.outgoing_pubrec(PubRec::new(
                        7,
                        Some(PubRecProperties {
                            reason_string: Some("stored".into()),
                            user_properties: vec![],
                        }),
                    ))
                    .unwrap()
                    .unwrap()
                } else {
                    s.outgoing_puback(PubAck::new(7, None)).unwrap().unwrap()
                };
                let old = s.completion_token(&reply).unwrap();
                if written {
                    s.acknowledgement_written(old);
                }
                s.resume_session().unwrap();
                let replay = s.next_resumed_packet();
                assert_eq!(replay, (!written).then_some(reply.clone()));
                let renewed = replay.as_ref().and_then(|p| s.completion_token(p));
                if !retransmit {
                    admit(&mut s, 8);
                    continue;
                }
                a.dup = true;
                let repeated = s.handle_incoming_publish(&mut a).unwrap().unwrap();
                assert_eq!(
                    repeated,
                    if written {
                        Packet::PubRec(PubRec::new(7, None))
                    } else {
                        reply
                    }
                );
                let token = s.completion_token(&repeated).unwrap();
                assert_ne!(old, token);
                if !written {
                    assert_eq!(renewed, Some(token));
                }
                blocked(&mut s, 8);
                s.acknowledgement_written(old);
                blocked(&mut s, 8);
                s.acknowledgement_written(token);
                if qos == QoS::ExactlyOnce {
                    blocked(&mut s, 8);
                    let comp = s
                        .handle_incoming_pubrel(&PubRel::new(7, None))
                        .unwrap()
                        .unwrap();
                    blocked(&mut s, 8);
                    complete(&mut s, &comp);
                }
                admit(&mut s, 8);
            }
        }
    }
    #[test]
    fn resumed_manual_duplicate_needs_exactly_one_slot() {
        for qos in [QoS::AtLeastOnce, QoS::ExactlyOnce] {
            for maximum in [1, 2] {
                let mut s = window(maximum);
                let mut a = inbound(7, qos);
                s.handle_incoming_publish(&mut a).unwrap();
                s.resume_session().unwrap();
                a.dup = true;
                assert!(s.handle_incoming_publish(&mut a).unwrap().is_none());
                if maximum == 1 {
                    blocked(&mut s, 8);
                }
                assert!(s.handle_incoming_publish(&mut a).unwrap().is_none());
                if maximum == 2 {
                    admit(&mut s, 8);
                    blocked(&mut s, 9);
                }
                s.resume_session().unwrap();
                admit(&mut s, 10);
                if maximum == 2 {
                    admit(&mut s, 11);
                }
                assert!(matches!(
                    s.handle_incoming_publish(&mut a),
                    Err(StateError::InvalidState)
                ));
            }
        }
    }
    #[test]
    fn old_pubcomp_and_dropped_append_do_not_change_current_credit() {
        let mut s = window(1);
        let mut a = inbound(7, QoS::ExactlyOnce);
        s.handle_incoming_publish(&mut a).unwrap();
        let rec = s.outgoing_pubrec(PubRec::new(7, None)).unwrap().unwrap();
        complete(&mut s, &rec);
        s.resume_session().unwrap();
        let comp = s
            .handle_incoming_pubrel(&PubRel::new(7, None))
            .unwrap()
            .unwrap();
        let prepared = s
            .prepare_incoming_publish(&mut inbound(9, QoS::AtLeastOnce))
            .unwrap()
            .unwrap();
        let _ = s.prepare_publish_commit(prepared).unwrap();
        admit(&mut s, 8);
        blocked(&mut s, 9);
        complete(&mut s, &comp);
        blocked(&mut s, 9);
        let ack = s.outgoing_puback(PubAck::new(8, None)).unwrap().unwrap();
        complete(&mut s, &ack);
        admit(&mut s, 9);
    }
    #[test]
    fn terminal_refusal_releases_only_the_current_exchange() {
        let mut s = window(1);
        s.handle_incoming_publish(&mut inbound(7, QoS::ExactlyOnce))
            .unwrap();
        let mut rec = PubRec::new(7, None);
        rec.reason = PubRecReason::NotAuthorized;
        let packet = s.outgoing_pubrec(rec).unwrap().unwrap();
        let stale = s.completion_token(&packet).unwrap();
        blocked(&mut s, 8);
        complete(&mut s, &packet);
        admit(&mut s, 7);
        s.acknowledgement_written(stale);
        blocked(&mut s, 8);
        s.clean();
        admit(&mut s, 8);
    }
    #[test]
    fn pending_puback_is_rebuilt_and_old_transport_receipt_cannot_complete_it() {
        let mut state = MqttState::new(10, true);
        state.defer_write_completion = true;
        let mut publication = Publish::new("in", QoS::AtLeastOnce, "body", None);
        publication.pkid = 7;
        state.handle_incoming_publish(&mut publication).unwrap();
        let ack = state
            .outgoing_puback(PubAck::new(7, None))
            .unwrap()
            .unwrap();
        let old = state.completion_token(&ack).unwrap();
        state.resume_session().unwrap();
        let ack = state.next_resumed_packet().unwrap();
        let new = state.completion_token(&ack).unwrap();
        assert_ne!(old, new);
        state.acknowledgement_written(old);
        assert_eq!(state.incoming_inflight(), 1);
        publication.dup = true;
        assert!(matches!(
            state.handle_incoming_publish(&mut publication).unwrap(),
            Some(Packet::PubAck(_))
        ));
        state.acknowledgement_written(new);
        assert_eq!(state.incoming_inflight(), 0);
    }
    #[test]
    fn positive_pubrec_survives_transport_replacement_until_pubcomp_is_written() {
        let mut state = MqttState::new(10, true);
        state.defer_write_completion = true;
        let mut publication = Publish::new("in", QoS::ExactlyOnce, "body", None);
        publication.pkid = 7;
        state.handle_incoming_publish(&mut publication).unwrap();
        state.outgoing_pubrec(PubRec::new(7, None)).unwrap();
        state.resume_session().unwrap();
        assert!(matches!(
            state.next_resumed_packet(),
            Some(Packet::PubRec(_))
        ));
        publication.dup = true;
        assert!(matches!(
            state.handle_incoming_publish(&mut publication).unwrap(),
            Some(Packet::PubRec(_))
        ));
        let packet = state
            .handle_incoming_pubrel(&PubRel::new(7, None))
            .unwrap()
            .unwrap();
        assert_eq!(state.incoming_inflight(), 1);
        state.acknowledgement_written(state.completion_token(&packet).unwrap());
        assert_eq!(state.incoming_inflight(), 0);
    }
    #[test]
    fn sent_qos2_does_not_expire_during_resume() {
        let mut state = MqttState::new(10, false);
        let properties = super::super::mqttbytes::v5::PublishProperties {
            message_expiry_interval: Some(0),
            ..Default::default()
        };
        let mut publication = Publish::new("out", QoS::ExactlyOnce, "body", Some(properties));
        publication.pkid = 1;
        state
            .handle_outgoing_packet(Request::Publish(publication))
            .unwrap();
        state.resume_session().unwrap();
        assert!(
            matches!(state.next_resumed_packet(), Some(Packet::Publish(p)) if p.pkid == 1 && p.dup)
        );
        assert_eq!(state.inflight(), 1);
        state.handle_incoming_pubrec(&PubRec::new(1, None)).unwrap();
        state.resume_session().unwrap();
        assert!(matches!(state.next_resumed_packet(), Some(Packet::PubRel(p)) if p.pkid == 1));
        assert!(state.take_publication_retirements().is_empty());
    }
    #[test]
    fn publish_and_pubrel_recovery_use_their_own_original_order() {
        let mut state = MqttState::new(10, false);
        for id in [9, 1, 5] {
            let mut publication = Publish::new("out", QoS::ExactlyOnce, "body", None);
            publication.pkid = id;
            state
                .handle_outgoing_packet(Request::Publish(publication))
                .unwrap();
        }
        state.resume_session().unwrap();
        for id in [9, 1, 5] {
            assert!(
                matches!(state.next_resumed_packet(), Some(Packet::Publish(p)) if p.pkid == id)
            );
        }
        for id in [5, 9, 1] {
            state
                .handle_incoming_pubrec(&PubRec::new(id, None))
                .unwrap();
        }
        state.resume_session().unwrap();
        for id in [5, 9, 1] {
            assert!(matches!(state.next_resumed_packet(), Some(Packet::PubRel(p)) if p.pkid == id));
        }
    }
}

#[cfg(test)]
mod publication_retirement_tests {
    use super::*;
    fn unsent_fixture() -> MqttState {
        let mut state = MqttState::new(4, false);
        for (id, qos, transmitted) in [
            (1, QoS::AtLeastOnce, false),
            (2, QoS::AtLeastOnce, true),
            (3, QoS::ExactlyOnce, false),
        ] {
            let mut publish = Publish::new("out", qos, "body", None);
            publish.pkid = id;
            state
                .handle_outgoing_packet(Request::Publish(publish))
                .unwrap();
            state.track_publish_transmission(
                id,
                RuntimeArc::new(RuntimeAtomicBool::new(transmitted)),
            );
        }
        state.resume_session().unwrap();
        assert!(
            matches!(state.next_resumed_packet(), Some(Packet::Publish(p)) if p.pkid == 2 && p.dup)
        );
        state
    }
    #[test]
    fn resume_reports_only_removed_unsent_publications_once() {
        let mut state = unsent_fixture();
        let facts = state.take_publication_retirements();
        let mut ids: Vec<_> = facts.iter().map(|fact| fact.packet_id).collect();
        ids.sort_unstable();
        assert_eq!(ids, vec![1, 3]);
        assert_eq!(state.inflight(), 1);
        assert!(state.take_publication_retirements().is_empty());
        state.resume_session().unwrap();
        assert!(state.take_publication_retirements().is_empty());
        state
            .handle_incoming_packet(&mut Packet::PubAck(PubAck::new(2, None)))
            .unwrap();
        assert_eq!(state.inflight(), 0);
        assert!(state.take_publication_retirements().is_empty());
    }
    #[test]
    fn retirement_backing_follows_the_drain() {
        let mut state = unsent_fixture();
        let before = state.retained_bytes();
        let capacity = state.publication_retirements.capacity();
        let inflight = state.inflight();
        let facts = state.take_publication_retirements();
        assert_eq!(
            before - state.retained_bytes(),
            capacity * std::mem::size_of::<PublicationRetirement>()
        );
        assert_eq!(facts.capacity(), capacity);
        assert!(!facts.is_empty());
        assert_eq!(state.inflight(), inflight);
        assert!(state.take_publication_retirements().is_empty());
    }
    fn expired_fixture(sibling: bool) -> MqttState {
        let mut state = MqttState::new(4, false);
        for (id, qos, expiry) in [(1, QoS::AtLeastOnce, 2), (2, QoS::ExactlyOnce, 0)] {
            if id == 2 && !sibling {
                continue;
            }
            let properties = crate::v5::mqttbytes::v5::PublishProperties {
                message_expiry_interval: Some(expiry),
                ..Default::default()
            };
            let mut publish = Publish::new("out", qos, "body", Some(properties));
            publish.pkid = id;
            state
                .handle_outgoing_packet(Request::Publish(publish))
                .unwrap();
            state.track_publish_transmission(id, RuntimeArc::new(RuntimeAtomicBool::new(true)));
        }
        state
    }

    #[test]
    fn qos1_replay_ages_only_the_clone_and_keeps_its_slot_until_puback() {
        for sibling in [false, true] {
            let mut state = expired_fixture(sibling);
            let count = state.inflight();
            let canonical = state.outgoing_pub[1].clone().unwrap();
            let started = state.outgoing_expiry_started[&1];
            for (age, remaining) in [(0, 2), (1, 1), (2, 0), (3, 0)] {
                let now = started + std::time::Duration::from_secs(age);
                state.resume_session().unwrap();
                let mut expected = canonical.clone();
                expected.dup = true;
                expected
                    .properties
                    .as_mut()
                    .unwrap()
                    .message_expiry_interval = Some(remaining);
                assert_eq!(
                    state.next_resumed_packet_at(now),
                    Some(Packet::Publish(expected))
                );
                assert_eq!(state.outgoing_expiry_started[&1], started);
                assert_eq!(state.outgoing_pub[1].as_ref(), Some(&canonical));
                if sibling {
                    assert!(
                        matches!(state.next_resumed_packet_at(now),Some(Packet::Publish(p)) if p.pkid==2 && p.dup)
                    );
                }
                assert!(state.next_resumed_packet_at(now).is_none());
                assert!(state.take_publication_retirements().is_empty());
                assert_eq!(state.inflight(), count);
            }
            state.handle_incoming_puback(&PubAck::new(1, None)).unwrap();
            assert_eq!(state.inflight(), count - 1);
            if sibling {
                state.handle_incoming_pubrec(&PubRec::new(2, None)).unwrap();
                state
                    .handle_incoming_pubcomp(&PubComp::new(2, None))
                    .unwrap();
            }
            assert_eq!(state.inflight(), 0);
        }
    }
}
