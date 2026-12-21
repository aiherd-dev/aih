//! Multiple direct TCP channels on one existing SSH wire session. Packet
//! sequencing belongs to the session; closing one channel never disconnects
//! its siblings. The older single-channel Attach API remains unchanged.
use crate::{decode_one, direct_tcpip, encode, Event, Packet};
use std::collections::BTreeMap;

const CHANNEL_LIMIT: usize = 32;
const WRITE_LIMIT: usize = 65536;
const FRAME_LIMIT: usize = 1024 * 1024;
const OUTBOUND_LIMIT: usize = 4 * 1024 * 1024;

#[derive(Debug)]
struct Channel {
    peer: Option<u32>,
    max_packet: usize,
    cancelled: bool,
}

pub struct ChannelEvent {
    pub channel: u32,
    pub event: Event,
}

#[derive(Default)]
pub struct TcpMux {
    channels: BTreeMap<u32, Channel>,
    highest_channel: Option<u32>,
    out: Vec<u8>,
    queued_packets: u64,
    sent_packets: u64,
    received_packets: u64,
    inbuf: Vec<u8>,
    closed: bool,
}

impl TcpMux {
    pub fn new() -> Self {
        Self::default()
    }

    fn push(&mut self, packet: Packet) {
        self.out.extend(encode(&packet));
        self.queued_packets += 1;
    }

    pub fn connect(&mut self, channel: u32, host: &str, port: u16) -> Result<(), String> {
        if self.closed {
            return Err("SSH session is closed".into());
        }
        if self.channels.len() >= CHANNEL_LIMIT
            || self.highest_channel.is_some_and(|last| channel <= last)
        {
            return Err("SSH channel limit or duplicate channel".into());
        }
        if host.is_empty()
            || host.len() > 253
            || port == 0
            || host.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err("Invalid TCP destination".into());
        }
        if self.out.len() > OUTBOUND_LIMIT - 1024 {
            return Err("SSH outbound queue is full".into());
        }
        self.channels.insert(
            channel,
            Channel {
                peer: None,
                max_packet: 32768,
                cancelled: false,
            },
        );
        self.highest_channel = Some(channel);
        self.push(direct_tcpip(channel, host, port.into(), "127.0.0.1", 0));
        Ok(())
    }

    pub fn input(&mut self, channel: u32, bytes: &[u8]) -> Result<(), String> {
        if self.closed {
            return Err("SSH session is closed".into());
        }
        let entry = self.channels.get(&channel).ok_or("Unknown SSH channel")?;
        let peer = entry
            .peer
            .filter(|_| !entry.cancelled)
            .ok_or("SSH channel is not open")?;
        let maximum = entry.max_packet;
        let overhead = bytes.len().div_ceil(maximum).saturating_mul(13);
        if bytes.len() > WRITE_LIMIT
            || self
                .out
                .len()
                .saturating_add(bytes.len())
                .saturating_add(overhead)
                > OUTBOUND_LIMIT - 1024
        {
            return Err("SSH outbound queue or write limit exceeded".into());
        }
        for part in bytes.chunks(maximum) {
            self.push(Packet::Data {
                recipient: peer,
                data: part.to_vec(),
            });
        }
        Ok(())
    }

    pub fn close_channel(&mut self, channel: u32) {
        let Some(entry) = self.channels.get_mut(&channel) else {
            return;
        };
        if let Some(peer) = entry.peer {
            self.channels.remove(&channel);
            self.push(Packet::Close { recipient: peer });
        } else {
            // The peer's channel number is not known until confirmation. Keep
            // only this small tombstone, then close the confirmed peer without
            // delivering Opened or any bytes to the cancelled caller.
            entry.cancelled = true;
        }
    }

    pub fn disconnect(&mut self) {
        if self.closed {
            return;
        }
        self.push(Packet::Disconnect);
        self.closed = true;
        self.channels.clear();
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }
    pub fn sent_packets(&self) -> u64 {
        self.sent_packets
    }
    pub fn outbound_packets(&self) -> u64 {
        self.sent_packets + self.queued_packets
    }
    pub fn received_packets(&self) -> u64 {
        self.received_packets
    }
    pub fn reset_inbound_partial(&mut self) {
        self.inbuf.clear();
    }
    pub fn take_outbound(&mut self) -> Vec<u8> {
        self.sent_packets += self.queued_packets;
        self.queued_packets = 0;
        std::mem::take(&mut self.out)
    }

    pub fn consume(&mut self, bytes: &[u8]) -> Result<Vec<ChannelEvent>, String> {
        if self.closed {
            return Ok(Vec::new());
        }
        if self.inbuf.len().saturating_add(bytes.len()) > FRAME_LIMIT * 2 {
            self.closed = true;
            self.inbuf.clear();
            return Err("SSH inbound buffer limit exceeded".into());
        }
        self.inbuf.extend_from_slice(bytes);
        let mut events = Vec::new();
        let mut offset = 0;
        while self.inbuf.len() - offset >= 4 {
            let length =
                u32::from_be_bytes(self.inbuf[offset..offset + 4].try_into().unwrap()) as usize;
            if length == 0 || length > FRAME_LIMIT {
                self.closed = true;
                self.inbuf.clear();
                return Err("Invalid SSH packet length".into());
            }
            if self.inbuf.len() - offset < length + 4 {
                break;
            }
            let packet = decode_one(&self.inbuf[offset + 4..offset + 4 + length]);
            offset += length + 4;
            let packet = match packet {
                Ok(packet) => packet,
                Err(_) => {
                    self.closed = true;
                    self.inbuf.clear();
                    return Err("Invalid SSH packet".into());
                }
            };
            self.received_packets += 1;
            self.event(packet, &mut events);
            if self.closed {
                break;
            }
        }
        self.inbuf.drain(..offset);
        Ok(events)
    }

    fn event(&mut self, packet: Packet, events: &mut Vec<ChannelEvent>) {
        let mut emit = |channel, event| events.push(ChannelEvent { channel, event });
        match packet {
            Packet::OpenConfirm {
                recipient,
                sender,
                max_packet,
                ..
            } => {
                let Some(entry) = self.channels.get_mut(&recipient) else {
                    return;
                };
                if entry.cancelled {
                    self.channels.remove(&recipient);
                    self.push(Packet::Close { recipient: sender });
                } else if entry.peer.is_none() && max_packet == 0 {
                    self.channels.remove(&recipient);
                    self.push(Packet::Close { recipient: sender });
                    emit(
                        recipient,
                        Event::Refused("Invalid SSH peer packet limit".into()),
                    );
                } else if entry.peer.is_none() && max_packet > 0 {
                    entry.peer = Some(sender);
                    entry.max_packet = (max_packet as usize).min(32768);
                    emit(recipient, Event::Opened);
                }
            }
            Packet::OpenFailure {
                recipient, desc, ..
            } => {
                if self
                    .channels
                    .remove(&recipient)
                    .is_some_and(|entry| !entry.cancelled)
                {
                    emit(recipient, Event::Refused(desc));
                }
            }
            Packet::Data { recipient, data }
            | Packet::ExtendedData {
                recipient, data, ..
            } => {
                if self
                    .channels
                    .get(&recipient)
                    .is_some_and(|entry| !entry.cancelled)
                {
                    emit(recipient, Event::Data(data));
                }
            }
            Packet::Close { recipient } => {
                if let Some(entry) = self.channels.remove(&recipient) {
                    if let Some(peer) = entry.peer {
                        self.push(Packet::Close { recipient: peer });
                    }
                    if !entry.cancelled {
                        emit(recipient, Event::Closed);
                    }
                }
            }
            Packet::Disconnect => {
                self.closed = true;
                for (channel, entry) in std::mem::take(&mut self.channels) {
                    if !entry.cancelled {
                        emit(channel, Event::Closed);
                    }
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode_batch;
    fn confirmed(channel: u32, peer: u32) -> Vec<u8> {
        encode(&Packet::OpenConfirm {
            recipient: channel,
            sender: peer,
            window: 0x7fff_ffff,
            max_packet: 32768,
        })
    }
    #[test]
    fn routes_interleaved_channels_and_closes_only_one() {
        let mut mux = TcpMux::new();
        mux.connect(1, "localhost", 80).unwrap();
        mux.connect(2, "localhost", 443).unwrap();
        assert_eq!(mux.outbound_packets(), 2);
        assert_eq!(decode_batch(&mux.take_outbound()).unwrap().len(), 2);
        mux.consume(&[confirmed(1, 51), confirmed(2, 52)].concat())
            .unwrap();
        mux.input(2, b"two").unwrap();
        mux.close_channel(1);
        assert_eq!(
            decode_batch(&mux.take_outbound()).unwrap(),
            vec![
                Packet::Data {
                    recipient: 52,
                    data: b"two".to_vec()
                },
                Packet::Close { recipient: 51 }
            ]
        );
        let data = encode(&Packet::Data {
            recipient: 2,
            data: b"reply".to_vec(),
        });
        assert!(mux.consume(&data[..3]).unwrap().is_empty());
        let events = mux.consume(&data[3..]).unwrap();
        assert_eq!(events[0].channel, 2);
        assert!(matches!(&events[0].event, Event::Data(bytes) if bytes == b"reply"));
        assert!(!mux.is_closed());
        assert_eq!(mux.received_packets(), 3);
    }
    #[test]
    fn cancelled_open_closes_confirmed_peer_without_open_event() {
        let mut mux = TcpMux::new();
        mux.connect(7, "localhost", 80).unwrap();
        mux.take_outbound();
        mux.close_channel(7);
        assert!(mux.consume(&confirmed(7, 91)).unwrap().is_empty());
        assert_eq!(
            decode_batch(&mux.take_outbound()).unwrap(),
            vec![Packet::Close { recipient: 91 }]
        );
    }
    #[test]
    fn limits_channels_writes_and_malformed_frames_without_affecting_attach() {
        let mut mux = TcpMux::new();
        for channel in 0..32 {
            mux.connect(channel, "localhost", 80).unwrap();
        }
        assert!(mux.connect(33, "localhost", 80).is_err());
        mux.consume(&confirmed(0, 0)).unwrap();
        assert!(mux.input(0, &vec![0; 65537]).is_err());
        assert!(mux.consume(&u32::MAX.to_be_bytes()).is_err());
        assert!(mux.is_closed());
    }
    #[test]
    fn resumed_partial_frame_and_refusal_preserve_session_sequence() {
        let mut mux = TcpMux::new();
        mux.connect(1, "localhost", 80).unwrap();
        mux.connect(2, "localhost", 80).unwrap();
        mux.take_outbound();
        let refusal = encode(&Packet::OpenFailure {
            recipient: 1,
            reason: 2,
            desc: "refused".into(),
        });
        mux.consume(&refusal[..5]).unwrap();
        mux.reset_inbound_partial();
        let events = mux.consume(&refusal).unwrap();
        assert_eq!(events[0].channel, 1);
        assert!(matches!(&events[0].event,Event::Refused(reason) if reason=="refused"));
        assert!(!mux.is_closed());
        assert_eq!(mux.received_packets(), 1);
        assert_eq!(mux.sent_packets(), 2);
        mux.consume(&confirmed(2, 2)).unwrap();
        mux.input(2, &vec![1; 65536]).unwrap();
        assert_eq!(mux.outbound_packets(), 4);
        assert_eq!(decode_batch(&mux.take_outbound()).unwrap().len(), 2);
    }

    #[test]
    fn peer_packet_limit_and_total_outbound_bytes_are_bounded() {
        let mut mux = TcpMux::new();
        mux.connect(1, "localhost", 80).unwrap();
        mux.take_outbound();
        mux.consume(&encode(&Packet::OpenConfirm {
            recipient: 1,
            sender: 7,
            window: 0x7fff_ffff,
            max_packet: 7,
        }))
        .unwrap();
        mux.input(1, &[9; 25]).unwrap();
        let batch = decode_batch(&mux.take_outbound()).unwrap();
        assert_eq!(batch.len(), 4);
        assert!(batch
            .iter()
            .all(|packet| matches!(packet,Packet::Data{recipient:7,data} if data.len()<=7)));
        while mux.input(1, &[1; 65536]).is_ok() {}
        assert!(mux.out.len() <= OUTBOUND_LIMIT);
        mux.close_channel(1);
        assert!(
            mux.connect(1, "localhost", 80).is_err(),
            "closed IDs must never be reused in one session"
        );
    }

    #[test]
    fn partial_frame_accumulation_is_limited_before_decode() {
        let mut mux = TcpMux::new();
        assert!(mux.consume(&vec![0; FRAME_LIMIT * 2 + 1]).is_err());
        assert!(mux.inbuf.is_empty());
        assert!(mux.is_closed());
    }

    #[test]
    fn an_early_tcp_banner_is_buffered_for_its_known_opening_channel() {
        let mut mux = TcpMux::new();
        mux.connect(1, "localhost", 80).unwrap();
        let events = mux
            .consume(
                &[
                    encode(&Packet::Data {
                        recipient: 1,
                        data: b"banner".to_vec(),
                    }),
                    confirmed(1, 7),
                ]
                .concat(),
            )
            .unwrap();
        assert_eq!(events.len(), 2);
        assert!(matches!(&events[0].event,Event::Data(bytes) if bytes==b"banner"));
        assert!(matches!(events[1].event, Event::Opened));
    }
}
