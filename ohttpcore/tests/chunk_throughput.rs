//! How fast the envelope's own crypto is, apart from any transport — the
//! question `tests/vnc_bandwidth.sh` raises and cannot answer, since its relay
//! leg has a websocket tunnel and an HTTP body in it too.
//!
//! `cargo test --release -p aih-ohttp --test chunk_throughput -- --nocapture`.
//! ⚠️ In debug this reports roughly what a debug relay carries, which is the
//! trap it exists to expose: the number says more about the profile than about
//! the code.

use std::time::Instant;

#[test]
fn seal_and_open_throughput() {
    let keys = aih_ohttp::Keys::derive(b"a throughput test, not a secret");
    let (sk, pk) = aih_ohttp::gen_kem_keypair();
    let cfg = aih_ohttp::key_config(1, &pk);
    let (blob, cctx) = aih_ohttp::encapsulate_request(&keys, &cfg, b"GET /x").unwrap();
    let (_req, sctx) = aih_ohttp::decapsulate_request(&keys, &[(1, &sk)], &blob).unwrap();

    const CHUNK: usize = 32 * 1024;
    const TOTAL: usize = 64 * 1024 * 1024;
    let data = vec![0x5au8; CHUNK];

    let (mut chunker, prefix) = aih_ohttp::ResponseChunker::new(&sctx).unwrap();
    let mut sealed: Vec<Vec<u8>> = Vec::with_capacity(TOTAL / CHUNK);
    let t0 = Instant::now();
    for _ in 0..TOTAL / CHUNK {
        sealed.push(chunker.seal_chunk(&data).unwrap());
    }
    let seal = t0.elapsed();

    let mut de = aih_ohttp::ResponseDechunker::new(&cctx);
    for f in de.push(&prefix).unwrap() {
        assert!(f.is_empty(), "the prefix is not a frame");
    }
    let t1 = Instant::now();
    let mut got = 0usize;
    for c in &sealed {
        for frame in de.push(c).unwrap() {
            got += frame.len();
        }
    }
    let open = t1.elapsed();

    let mb = TOTAL as f64 / 1e6;
    println!(
        "seal {:.0} MB/s, open {:.0} MB/s ({} KiB chunks, {} MB)",
        mb / seal.as_secs_f64(),
        mb / open.as_secs_f64(),
        CHUNK / 1024,
        mb as u64,
    );
    assert!(got > 0);
}
