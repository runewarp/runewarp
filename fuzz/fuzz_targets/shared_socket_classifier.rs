//! Datagram sequences for the Relay's shared Tunnel socket classifier.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| runewarp::fuzzing::shared_socket_classifier(data));
