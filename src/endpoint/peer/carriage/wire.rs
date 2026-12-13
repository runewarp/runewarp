//! How a link's inner QUIC packets cross its context.
//!
//! Inner QUIC sends no packet larger than [`LINK_PACKET`], but a packet that carries a full-size
//! datagram, such as a size check, can come out a few bytes shorter: Quinn leaves room for the
//! longest packet number and frame length, and bundles what it has. Such a packet would cross a
//! path that drops full link packets, and prove nothing. So every packet of at least [`PAD_FROM`]
//! bytes crosses as exactly a link packet, and a receiver passes one to QUIC only in that form:
//!
//! - A packet shorter than [`PAD_FROM`], or exactly a link packet, crosses as it is.
//! - A packet in between crosses as one byte that counts the padding, the packet, and that many
//!   zero bytes. The first byte of a QUIC packet always has its fixed bit set (inner QUIC never
//!   greases it), and the count never does, so the two forms cannot be confused.
//!
//! Every packet has exactly one form. Anything else, such as a near-full packet that lost its
//! padding on the way, is dropped before QUIC sees it. The padding is plaintext and tells the Relay
//! nothing it could not count: the length of the packet inside, as an unpadded packet shows it.

use crate::tunnel::LINK_PACKET;

use super::super::SESSION_PAYLOAD;

/// The smallest inner QUIC packet that can carry a full session datagram: one header byte, no
/// connection ID, a one-byte packet number, the DATAGRAM frame type, a one-byte session ID, the
/// datagram and a 16-byte AEAD tag, which every cipher suite QUIC allows has ([RFC 9001 §5.3]).
/// Every packet this size or larger is padded to a link packet.
///
/// [RFC 9001 §5.3]: https://www.rfc-editor.org/rfc/rfc9001#section-5.3
pub(crate) const PAD_FROM: usize = 1 + 1 + 1 + 1 + SESSION_PAYLOAD + 16;

/// The most padding a packet takes, one byte less than the room between the two sizes.
const MAX_PADDING: usize = LINK_PACKET - 1 - PAD_FROM;

/// Set in the first byte of every QUIC packet.
const QUIC_FIXED_BIT: u8 = 0x40;

/// Why a packet on a context never reached QUIC.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Reject {
    /// A near-full packet that did not cross as a link packet.
    Unpadded,
    /// Larger than a link packet.
    Oversized,
    /// Padded wrongly, cut short, or empty.
    Noncanonical,
}

/// The form `packet` crosses in, using `buffer` if it needs padding, or `None` if it is larger
/// than a link packet.
pub(super) fn encode<'a>(packet: &'a [u8], buffer: &'a mut [u8; LINK_PACKET]) -> Option<&'a [u8]> {
    let length = packet.len();
    if length < PAD_FROM || length == LINK_PACKET {
        return Some(packet);
    }
    if length > LINK_PACKET {
        return None;
    }
    let padding = LINK_PACKET - 1 - length;
    buffer[0] = u8::try_from(padding).ok()?;
    buffer[1..=length].copy_from_slice(packet);
    buffer[1 + length..].fill(0);
    Some(&buffer[..])
}

/// The QUIC packet that crossed as `wire`, if it crossed in the one form it is sent in.
pub(super) fn decode(wire: &[u8]) -> Result<&[u8], Reject> {
    let Some(&first) = wire.first() else {
        return Err(Reject::Noncanonical);
    };
    if wire.len() > LINK_PACKET {
        return Err(Reject::Oversized);
    }
    if first & QUIC_FIXED_BIT != 0 {
        return match wire.len() {
            length if length < PAD_FROM || length == LINK_PACKET => Ok(wire),
            _ => Err(Reject::Unpadded),
        };
    }
    let padding = usize::from(first);
    if wire.len() != LINK_PACKET || padding > MAX_PADDING {
        return Err(Reject::Noncanonical);
    }
    let (packet, zeros) = wire[1..].split_at(LINK_PACKET - 1 - padding);
    if zeros.iter().any(|&byte| byte != 0) || packet[0] & QUIC_FIXED_BIT == 0 {
        return Err(Reject::Noncanonical);
    }
    Ok(packet)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A QUIC short-header packet of `length` bytes: its first byte has the fixed bit set.
    fn quic(length: usize) -> Vec<u8> {
        let mut packet = vec![0x5a; length];
        packet[0] = 0x43;
        packet
    }

    #[test]
    fn near_full_packets_cross_as_exactly_a_link_packet_and_come_back_intact() {
        for length in [PAD_FROM, PAD_FROM + 7, LINK_PACKET - 1] {
            let packet = quic(length);
            let mut buffer = [0; LINK_PACKET];
            let wire = encode(&packet, &mut buffer).expect("carried");
            assert_eq!(wire.len(), LINK_PACKET, "{length}");
            assert_eq!(usize::from(wire[0]), LINK_PACKET - 1 - length);
            assert_eq!(decode(wire), Ok(&packet[..]), "{length}");
        }
    }

    #[test]
    fn smaller_and_full_packets_cross_as_they_are() {
        for length in [1, 100, PAD_FROM - 1, LINK_PACKET] {
            let packet = quic(length);
            let mut buffer = [0; LINK_PACKET];
            let wire = encode(&packet, &mut buffer).expect("carried");
            assert_eq!(wire, &packet[..], "{length}");
            assert_eq!(decode(wire), Ok(&packet[..]), "{length}");
        }
        let mut buffer = [0; LINK_PACKET];
        assert_eq!(encode(&quic(LINK_PACKET + 1), &mut buffer), None);
    }

    #[test]
    fn a_near_full_packet_counts_only_at_exactly_a_link_packet_in_its_one_form() {
        let packet = quic(LINK_PACKET - 9);
        let mut buffer = [0; LINK_PACKET];
        let wire = encode(&packet, &mut buffer).expect("carried").to_vec();

        // Without its padding, cut short or one byte long, it never reaches QUIC.
        assert_eq!(decode(&packet), Err(Reject::Unpadded));
        assert_eq!(decode(&wire[..LINK_PACKET - 1]), Err(Reject::Noncanonical));
        assert_eq!(decode(&[&wire[..], &[0]].concat()), Err(Reject::Oversized));
        // Padding that is not zero, or that claims too much, is no form it was sent in.
        let mut filled = wire.clone();
        filled[LINK_PACKET - 1] = 1;
        assert_eq!(decode(&filled), Err(Reject::Noncanonical));
        let mut longer = wire.clone();
        longer[0] = u8::try_from(LINK_PACKET - PAD_FROM).expect("small");
        assert_eq!(decode(&longer), Err(Reject::Noncanonical));
        // A padded packet holds QUIC, whose fixed bit is set.
        let mut hollow = wire.clone();
        hollow[1] = 0;
        assert_eq!(decode(&hollow), Err(Reject::Noncanonical));
        // A full packet of any other size is no packet at all.
        assert_eq!(decode(&quic(LINK_PACKET + 1)), Err(Reject::Oversized));
        assert_eq!(decode(&[]), Err(Reject::Noncanonical));
    }
}
