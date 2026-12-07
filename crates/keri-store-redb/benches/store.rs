//! Cost of accepting one event and of reading a key state and an event back, on file and in memory.

use std::hint::black_box;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use keri_cesr::crypto::digest::{Digest, DigestAlgorithm};
use keri_cesr::crypto::signer::{SignaturePlacement, Signer};
use keri_cesr::crypto::verifier::KeyTransferability;
use keri_kel::{KelStore, Kever, Kevery, LoggedEvent};
use keri_protocol::attachment::SignedMessageBuilder;
use keri_protocol::event::KeyEvent;
use keri_protocol::event::inception::InceptionBuilder;
use keri_protocol::event::interaction::InteractionBuilder;
use keri_protocol::event::timestamp::Timestamp;
use keri_protocol::prefix::PrefixDerivation;
use keri_protocol::stream::Message;
use keri_store_redb::RedbStore;

const STAMP: &str = "2021-01-01T00:00:00.000000+00:00";

static DATABASES: AtomicU32 = AtomicU32::new(0);

/// A database file of its own, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let number = DATABASES.fetch_add(1, Ordering::Relaxed);
        Self(std::env::temp_dir().join(format!("keri-store-redb-bench-{}-{number}.redb", std::process::id())))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// An accepted event with the key state after it.
#[derive(Clone)]
struct Accepted {
    kever: Kever,
    event: LoggedEvent,
}

fn signed(event: &KeyEvent, signer: &Signer) -> Option<Message> {
    let signature = signer
        .sign_indexed(event.raw(), SignaturePlacement::both_lists(0))
        .ok()?;
    let bytes = SignedMessageBuilder::new(event.serialized())
        .controller_signatures(vec![signature])
        .build()
        .ok()?;
    Message::from_bytes(bytes.as_bytes()).ok()
}

/// An identifier's inception and the interaction after it, as a `Kevery` stores them.
fn log() -> Option<(String, Accepted, Accepted)> {
    let key = Signer::from_seed(&[1; 32], KeyTransferability::Transferable).ok()?;
    let next = Signer::from_seed(&[2; 32], KeyTransferability::Transferable).ok()?;
    let inception = InceptionBuilder::new(vec![key.verifier().clone()])
        .next_key_digests(vec![Digest::derive(
            DigestAlgorithm::Blake3_256,
            &next.verifier().qb64_bytes().ok()?,
        )])
        .prefix_derivation(PrefixDerivation::Blake3_256)
        .build()
        .ok()?;
    let identifier = inception.identifier().clone();
    let interaction = InteractionBuilder::new(identifier.clone(), inception.said(), 1)
        .build()
        .ok()?;
    let stamp = Timestamp::parse(STAMP).ok()?;
    let mut kevery = Kevery::new();
    let mut accepted = Vec::new();
    for (sequence_number, event) in [(0, &inception), (1, &interaction)] {
        kevery.process(&signed(event, &key)?, &stamp).ok()?;
        accepted.push(Accepted {
            kever: kevery.kever(&identifier).ok()??,
            event: kevery.logged(&identifier, sequence_number).ok()??,
        });
    }
    let mut accepted = accepted.into_iter();
    Some((identifier.qb64().ok()?, accepted.next()?, accepted.next()?))
}

/// A store holding `log`, in a file when `scratch` is given.
fn holding(scratch: Option<&Scratch>, identifier: &str, log: &[&Accepted]) -> Option<RedbStore> {
    let mut store = match scratch {
        Some(scratch) => RedbStore::create(&scratch.0).ok()?,
        None => RedbStore::in_memory().ok()?,
    };
    for (sequence_number, accepted) in (0..).zip(log) {
        store
            .accept(
                identifier,
                accepted.kever.clone(),
                sequence_number,
                accepted.event.clone(),
            )
            .ok()?;
    }
    Some(store)
}

fn benchmark_store(criterion: &mut Criterion) {
    let Some((identifier, inception, interaction)) = log() else {
        return;
    };
    let mut group = criterion.benchmark_group("store");
    for in_file in [true, false] {
        let backend = if in_file { "file" } else { "memory" };
        group.bench_function(format!("{backend}/accept_one_event"), |bencher| {
            bencher.iter_batched(
                || {
                    let scratch = in_file.then(Scratch::new);
                    let store = holding(scratch.as_ref(), &identifier, &[&inception]);
                    (store, scratch, interaction.clone())
                },
                |(store, scratch, accepted)| {
                    let mut store = store?;
                    store
                        .accept(black_box(&identifier), accepted.kever, 1, accepted.event)
                        .ok()?;
                    Some((store, scratch))
                },
                BatchSize::PerIteration,
            );
        });
        let scratch = in_file.then(Scratch::new);
        let Some(store) = holding(scratch.as_ref(), &identifier, &[&inception, &interaction]) else {
            return;
        };
        group.bench_function(format!("{backend}/read_kever"), |bencher| {
            bencher.iter(|| store.kever(black_box(&identifier)));
        });
        group.bench_function(format!("{backend}/read_logged_event"), |bencher| {
            bencher.iter(|| store.event(black_box(&identifier), 1));
        });
    }
    group.finish();
}

criterion_group!(benches, benchmark_store);
criterion_main!(benches);
