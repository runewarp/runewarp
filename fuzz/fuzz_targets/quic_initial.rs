//! Client Initial datagrams for the Relay's QUIC Initial parser.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| runewarp::fuzzing::quic_initial(data));
