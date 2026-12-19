//! Passive observations of publications removed by explicit recovery.

/// A publication removed before transmission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicationRetirement {
    pub packet_id: u16,
}
