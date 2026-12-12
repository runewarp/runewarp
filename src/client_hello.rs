use std::fmt;
use std::io::Cursor;
use std::time::Duration;

use rustls::server::Acceptor;
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::hostname::PublicHostname;

pub const CLIENT_HELLO_BUFFER_LIMIT: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedClientHello {
    buffered_bytes: Vec<u8>,
    public_hostname: PublicHostname,
    alpn_protocols: Vec<Vec<u8>>,
}

impl ParsedClientHello {
    pub fn buffered_bytes(&self) -> &[u8] {
        &self.buffered_bytes
    }

    pub fn into_buffered_bytes(self) -> Vec<u8> {
        self.buffered_bytes
    }

    pub fn public_hostname(&self) -> &PublicHostname {
        &self.public_hostname
    }

    pub fn offers_alpn_protocol(&self, protocol: &[u8]) -> bool {
        self.alpn_protocols
            .iter()
            .any(|offered| offered.as_slice() == protocol)
    }

    pub fn into_parts(self) -> (PublicHostname, Vec<u8>) {
        (self.public_hostname, self.buffered_bytes)
    }
}

#[derive(Debug)]
pub enum ClientHelloError {
    Io(std::io::Error),
    InvalidTls,
    InvalidSni,
    MissingSni,
    TimedOut { timeout: Duration },
    TooLong { limit: usize },
    UnexpectedEof,
}

impl fmt::Display for ClientHelloError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(_) => formatter.write_str("client hello IO error"),
            Self::InvalidTls => formatter.write_str("invalid TLS client hello"),
            Self::InvalidSni => formatter.write_str("invalid SNI in client hello"),
            Self::MissingSni => formatter.write_str("missing SNI in client hello"),
            Self::TimedOut { timeout } => {
                write!(
                    formatter,
                    "client hello did not complete within {timeout:?}"
                )
            }
            Self::TooLong { limit } => {
                write!(formatter, "client hello exceeded the {limit}-byte limit")
            }
            Self::UnexpectedEof => {
                formatter.write_str("client connection closed before the client hello completed")
            }
        }
    }
}

impl std::error::Error for ClientHelloError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::InvalidTls
            | Self::InvalidSni
            | Self::MissingSni
            | Self::TimedOut { .. }
            | Self::TooLong { .. }
            | Self::UnexpectedEof => None,
        }
    }
}

#[cfg(test)]
pub(crate) async fn read_client_hello_with_timeout<R>(
    reader: &mut R,
    timeout: Duration,
) -> Result<ParsedClientHello, ClientHelloError>
where
    R: AsyncRead + Unpin,
{
    tokio::time::timeout(timeout, read_client_hello(reader))
        .await
        .map_err(|_| ClientHelloError::TimedOut { timeout })?
}

pub async fn read_client_hello<R>(reader: &mut R) -> Result<ParsedClientHello, ClientHelloError>
where
    R: AsyncRead + Unpin,
{
    let mut acceptor = Acceptor::default();
    let mut buffered_bytes = Vec::new();
    let mut read_buffer = [0_u8; 4096];

    loop {
        let read = reader
            .read(&mut read_buffer)
            .await
            .map_err(ClientHelloError::Io)?;
        if read == 0 {
            return Err(ClientHelloError::UnexpectedEof);
        }

        buffered_bytes.extend_from_slice(&read_buffer[..read]);
        if buffered_bytes.len() > CLIENT_HELLO_BUFFER_LIMIT {
            return Err(ClientHelloError::TooLong {
                limit: CLIENT_HELLO_BUFFER_LIMIT,
            });
        }

        let mut cursor = Cursor::new(&read_buffer[..read]);
        acceptor
            .read_tls(&mut cursor)
            .map_err(ClientHelloError::Io)?;

        match acceptor.accept() {
            Ok(Some(accepted)) => return parsed_client_hello(&accepted, buffered_bytes),
            Ok(None) => {}
            Err((_error, _alert)) => return Err(ClientHelloError::InvalidTls),
        }
    }
}

/// TLS record header for a handshake record. rustls reads QUIC's TLS 1.3 ClientHello the same way
/// whatever legacy record version precedes it.
const HANDSHAKE_RECORD_HEADER: [u8; 3] = [0x16, 0x03, 0x01];
const MAX_RECORD_PAYLOAD: usize = 16 * 1024;

/// Reads a ClientHello handshake message that arrived in QUIC CRYPTO frames.
///
/// QUIC carries TLS handshake messages without TLS records, so this frames the message as
/// handshake records and hands them to the same rustls `Acceptor` the TCP path uses. The result
/// buffers no bytes: QUIC datagrams are forwarded whole, not replayed from this message.
pub(crate) fn parse_client_hello_message(
    message: &[u8],
) -> Result<ParsedClientHello, ClientHelloError> {
    if message.len() > CLIENT_HELLO_BUFFER_LIMIT {
        return Err(ClientHelloError::TooLong {
            limit: CLIENT_HELLO_BUFFER_LIMIT,
        });
    }
    let mut records = Vec::with_capacity(message.len() + 2 * HANDSHAKE_RECORD_HEADER.len() + 4);
    for chunk in message.chunks(MAX_RECORD_PAYLOAD) {
        records.extend_from_slice(&HANDSHAKE_RECORD_HEADER);
        let length = u16::try_from(chunk.len()).map_err(|_| ClientHelloError::InvalidTls)?;
        records.extend_from_slice(&length.to_be_bytes());
        records.extend_from_slice(chunk);
    }
    let mut acceptor = Acceptor::default();
    let mut cursor = Cursor::new(records.as_slice());
    while cursor.position() < records.len() as u64 {
        acceptor
            .read_tls(&mut cursor)
            .map_err(|_| ClientHelloError::InvalidTls)?;
    }
    match acceptor.accept() {
        Ok(Some(accepted)) => parsed_client_hello(&accepted, Vec::new()),
        Ok(None) | Err(_) => Err(ClientHelloError::InvalidTls),
    }
}

fn parsed_client_hello(
    accepted: &rustls::server::Accepted,
    buffered_bytes: Vec<u8>,
) -> Result<ParsedClientHello, ClientHelloError> {
    let client_hello = accepted.client_hello();
    let server_name = client_hello
        .server_name()
        .ok_or(ClientHelloError::MissingSni)?;
    let public_hostname =
        PublicHostname::from_visitor(server_name).map_err(|_| ClientHelloError::InvalidSni)?;
    let alpn_protocols = client_hello
        .alpn()
        .into_iter()
        .flatten()
        .map(|protocol| protocol.to_vec())
        .collect();
    Ok(ParsedClientHello {
        buffered_bytes,
        public_hostname,
        alpn_protocols,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io;
    use std::net::{IpAddr, Ipv4Addr};
    use std::pin::Pin;
    use std::sync::Arc;
    use std::task::{Context, Poll};

    use proptest::collection::vec as prop_vec;
    use proptest::prelude::*;
    use rcgen::generate_simple_self_signed;
    use rustls::ClientConnection;
    use rustls::RootCertStore;
    use rustls::pki_types::{CertificateDer, ServerName};
    use tokio::io::AsyncWriteExt;
    use tokio::io::{AsyncRead, ReadBuf};
    use tokio::time::Duration;

    use crate::hostname::PublicHostname;

    use super::{
        CLIENT_HELLO_BUFFER_LIMIT, ClientHelloError, ParsedClientHello, parse_client_hello_message,
        read_client_hello, read_client_hello_with_timeout,
    };

    #[tokio::test(start_paused = true)]
    async fn times_out_zero_byte_input() {
        let (mut reader, _writer) = tokio::io::duplex(64);
        let timeout = Duration::from_secs(5);

        let error = read_client_hello_with_timeout(&mut reader, timeout)
            .await
            .unwrap_err();

        assert!(matches!(error, ClientHelloError::TimedOut { timeout: value } if value == timeout));
    }

    #[tokio::test(start_paused = true)]
    async fn times_out_partial_input() {
        let (mut reader, mut writer) = tokio::io::duplex(64);
        writer.write_all(&[0x16, 0x03, 0x03]).await.unwrap();
        let timeout = Duration::from_secs(5);

        let error = read_client_hello_with_timeout(&mut reader, timeout)
            .await
            .unwrap_err();

        assert!(matches!(error, ClientHelloError::TimedOut { timeout: value } if value == timeout));
    }

    #[tokio::test]
    async fn parses_sni_from_a_valid_client_hello() {
        let server_name = "app.example.test";
        let client_hello = build_client_hello(ServerName::try_from(server_name).unwrap());
        let parsed = parse_from_chunks(vec![client_hello.clone()]).await.unwrap();

        assert_eq!(
            parsed.public_hostname(),
            &PublicHostname::try_from(server_name).unwrap()
        );
        assert_eq!(parsed.buffered_bytes(), client_hello.as_slice());
    }

    #[tokio::test]
    async fn parses_single_label_sni_so_the_relay_can_still_answer_it() {
        let client_hello = build_client_hello(ServerName::try_from("LocalHost").unwrap());
        let parsed = parse_from_chunks(vec![client_hello]).await.unwrap();

        assert_eq!(parsed.public_hostname().as_str(), "localhost");
    }

    #[tokio::test]
    async fn preserves_extra_bytes_read_past_the_client_hello() {
        let client_hello = build_client_hello(ServerName::try_from("app.example.test").unwrap());
        let mut buffered = client_hello.clone();
        buffered.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);

        let parsed = parse_from_chunks(vec![buffered.clone()]).await.unwrap();

        assert_eq!(parsed.public_hostname().as_str(), "app.example.test");
        assert_eq!(parsed.buffered_bytes(), buffered.as_slice());
    }

    #[tokio::test]
    async fn normalizes_the_parsed_server_name_for_routing() {
        let client_hello = build_client_hello(ServerName::try_from("App.Example.Test").unwrap());

        let parsed = parse_from_chunks(vec![client_hello]).await.unwrap();

        assert_eq!(parsed.public_hostname().as_str(), "app.example.test");
    }

    #[tokio::test]
    async fn parses_a_client_hello_split_across_multiple_tls_records() {
        let client_hello = build_client_hello(ServerName::try_from("app.example.test").unwrap());
        let split_client_hello = split_tls_record(&client_hello, 19);
        let chunks = split_client_hello
            .iter()
            .copied()
            .map(|byte| vec![byte])
            .collect();

        let parsed = parse_from_chunks(chunks).await.unwrap();

        assert_eq!(parsed.public_hostname().as_str(), "app.example.test");
        assert_eq!(parsed.buffered_bytes(), split_client_hello.as_slice());
    }

    #[tokio::test]
    async fn rejects_a_client_hello_without_sni() {
        let server_name = ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into());
        let client_hello = build_client_hello(server_name);
        let error = parse_from_chunks(vec![client_hello]).await.unwrap_err();

        assert!(matches!(error, ClientHelloError::MissingSni));
    }

    #[tokio::test]
    async fn enforces_the_client_hello_size_limit() {
        let mut oversized = vec![0x16, 0x03, 0x03, 0x40, 0x01];
        oversized.extend(std::iter::repeat_n(0_u8, CLIENT_HELLO_BUFFER_LIMIT));

        let error = parse_from_chunks(vec![oversized]).await.unwrap_err();

        assert!(matches!(
            error,
            ClientHelloError::TooLong {
                limit: CLIENT_HELLO_BUFFER_LIMIT
            }
        ));
    }

    #[test]
    fn reads_a_quic_client_hello_message_into_the_parsed_client_hello() {
        let message = crate::quic_initial::test_support::quic_client_hello(
            Some("App.Example.Test"),
            &[b"h3"],
        );

        let parsed = parse_client_hello_message(&message).unwrap();

        assert_eq!(parsed.public_hostname().as_str(), "app.example.test");
        assert!(parsed.offers_alpn_protocol(b"h3"));
        assert!(parsed.buffered_bytes().is_empty());
    }

    #[test]
    fn reads_a_quic_client_hello_without_sni_as_missing_sni() {
        let message = crate::quic_initial::test_support::quic_client_hello(None, &[b"h3"]);

        let error = parse_client_hello_message(&message).unwrap_err();

        assert!(matches!(error, ClientHelloError::MissingSni));
    }

    #[test]
    fn rejects_a_handshake_message_that_is_not_a_client_hello() {
        let mut message =
            crate::quic_initial::test_support::quic_client_hello(Some("app.example.test"), &[]);
        message[0] = 2;

        let error = parse_client_hello_message(&message).unwrap_err();

        assert!(matches!(error, ClientHelloError::InvalidTls));
    }

    async fn parse_from_chunks(
        chunks: Vec<Vec<u8>>,
    ) -> Result<ParsedClientHello, ClientHelloError> {
        let mut reader = ChunkedReader::new(chunks);
        read_client_hello(&mut reader).await
    }

    fn parse_from_chunks_blocking(
        chunks: Vec<Vec<u8>>,
    ) -> Result<ParsedClientHello, ClientHelloError> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("property tests should be able to build a runtime")
            .block_on(parse_from_chunks(chunks))
    }

    fn build_client_hello(server_name: ServerName<'static>) -> Vec<u8> {
        let trusted_cert = generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let cert_der = CertificateDer::from(trusted_cert.cert);
        let mut roots = RootCertStore::empty();
        roots.add(cert_der).unwrap();

        let config = crate::crypto::client_config_builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut connection = ClientConnection::new(Arc::new(config), server_name).unwrap();
        let mut bytes = Vec::new();
        connection.write_tls(&mut bytes).unwrap();
        bytes
    }

    fn split_tls_record(bytes: &[u8], first_record_body_len: usize) -> Vec<u8> {
        assert!(bytes.len() > 5);

        let header = &bytes[..5];
        let body = &bytes[5..];
        assert!(first_record_body_len > 0);
        assert!(first_record_body_len < body.len());

        let second_record_body_len = body.len() - first_record_body_len;
        let mut fragmented = Vec::with_capacity(bytes.len() + 5);

        fragmented.extend_from_slice(&[
            header[0],
            header[1],
            header[2],
            ((first_record_body_len >> 8) & 0xff) as u8,
            (first_record_body_len & 0xff) as u8,
        ]);
        fragmented.extend_from_slice(&body[..first_record_body_len]);
        fragmented.extend_from_slice(&[
            header[0],
            header[1],
            header[2],
            ((second_record_body_len >> 8) & 0xff) as u8,
            (second_record_body_len & 0xff) as u8,
        ]);
        fragmented.extend_from_slice(&body[first_record_body_len..]);

        fragmented
    }

    fn chunk_bytes(bytes: Vec<u8>, chunk_sizes: Vec<usize>) -> Vec<Vec<u8>> {
        let mut chunks = Vec::new();
        let mut offset = 0;
        for chunk_size in chunk_sizes {
            if offset >= bytes.len() {
                break;
            }
            let end = (offset + chunk_size).min(bytes.len());
            chunks.push(bytes[offset..end].to_vec());
            offset = end;
        }
        if offset < bytes.len() || chunks.is_empty() {
            chunks.push(bytes[offset..].to_vec());
        }
        chunks
    }

    struct ChunkedReader {
        chunks: VecDeque<Vec<u8>>,
    }

    impl ChunkedReader {
        fn new(chunks: Vec<Vec<u8>>) -> Self {
            Self {
                chunks: chunks.into(),
            }
        }
    }

    impl AsyncRead for ChunkedReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let Some(front) = self.chunks.front_mut() else {
                return Poll::Ready(Ok(()));
            };

            let written = front.len().min(buffer.remaining());
            buffer.put_slice(&front[..written]);

            if written == front.len() {
                self.chunks.pop_front();
            } else {
                front.drain(..written);
            }

            Poll::Ready(Ok(()))
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(16))]

        #[test]
        fn preserves_valid_client_hellos_across_chunk_boundaries(
            chunk_sizes in prop_vec(1usize..32, 0..32),
            trailing_bytes in prop_vec(any::<u8>(), 0..32),
        ) {
            let client_hello = build_client_hello(ServerName::try_from("App.Example.Test").unwrap());
            let mut buffered = client_hello.clone();
            buffered.extend_from_slice(&trailing_bytes);

            let parsed = parse_from_chunks_blocking(chunk_bytes(buffered.clone(), chunk_sizes)).unwrap();

            prop_assert_eq!(parsed.public_hostname().as_str(), "app.example.test");
            prop_assert!(buffered.starts_with(parsed.buffered_bytes()));
            prop_assert!(parsed.buffered_bytes().len() >= client_hello.len());
        }
    }
}
