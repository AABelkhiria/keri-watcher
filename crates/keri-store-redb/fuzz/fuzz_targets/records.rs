#![no_main]
#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, Ordering};

use keri_cesr::crypto::digest::{Digest, DigestAlgorithm};
use keri_cesr::crypto::signer::{SignaturePlacement, Signer};
use keri_cesr::crypto::verifier::KeyTransferability;
use keri_kel::{
    Escrow, EscrowLifetimes, EscrowStore, KelError, KelStore, Kevery, ReceiptStore, ReplyStore, StoreError,
};
use keri_protocol::attachment::{ReceiptCouple, SignatureSeal, SignedMessageBuilder};
use keri_protocol::event::KeyEvent;
use keri_protocol::event::inception::InceptionBuilder;
use keri_protocol::event::interaction::InteractionBuilder;
use keri_protocol::event::query::{QueryArguments, QueryBuilder};
use keri_protocol::event::receipt::ReceiptBuilder;
use keri_protocol::event::reply::route::{LocationScheme, ReplyRoute, Scheme};
use keri_protocol::event::timestamp::Timestamp;
use keri_protocol::prefix::{IdentifierPrefix, PrefixDerivation};
use keri_protocol::stream::Message;
use keri_store_redb::{RedbStore, Sighting};
use libfuzzer_sys::fuzz_target;
use redb::{Database, ReadableTable, TableDefinition};

type Failure = Box<dyn std::error::Error>;

const STAMP: &str = "2021-01-01T00:00:00.000000+00:00";
const LATER: &str = "2021-01-01T02:00:00.000000+00:00";

/// The store's tables, by the names it gives them.
const TABLES: [&str; 14] = [
    "kevers", "kels", "sups", "escrows", "arrivals", "receipts", "ksns", "ends", "locs", "obvs", "oobis", "rpes",
    "qnfs", "dups",
];

const REASONS: [Escrow; 7] = [
    Escrow::OutOfOrder,
    Escrow::PartiallySigned,
    Escrow::PartiallyWitnessed,
    Escrow::PartiallyDelegated,
    Escrow::LikelyDuplicitous,
    Escrow::Misfit,
    Escrow::Delegable,
];

/// A database with a record in most tables, and a query for its identifier.
struct Seed {
    database: Vec<u8>,
    identifier: String,
    query: Message,
}

static SEED: OnceLock<Seed> = OnceLock::new();
static DATABASES: AtomicU32 = AtomicU32::new(0);

fn scratch() -> PathBuf {
    let number = DATABASES.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("keri-store-redb-fuzz-{}-{number}.redb", std::process::id()))
}

fn signer(seed: u8, transferability: KeyTransferability) -> Result<Signer, Failure> {
    Ok(Signer::from_seed(&[seed; 32], transferability)?)
}

fn prefix(signer: &Signer) -> Result<IdentifierPrefix, Failure> {
    Ok(IdentifierPrefix::from_qb64(&signer.verifier().qb64()?)?)
}

fn signed(event: &KeyEvent, key: &Signer, witness: Option<&Signer>) -> Result<Message, Failure> {
    let mut builder = SignedMessageBuilder::new(event.serialized())
        .controller_signatures(vec![key.sign_indexed(event.raw(), SignaturePlacement::both_lists(0))?]);
    if let Some(witness) = witness {
        builder = builder.witness_signatures(vec![
            witness.sign_indexed(event.raw(), SignaturePlacement::both_lists(0))?,
        ]);
    }
    Ok(Message::from_bytes(builder.build()?.as_bytes())?)
}

fn seed() -> Result<Seed, Failure> {
    let (key, next, witness) = (
        signer(1, KeyTransferability::Transferable)?,
        signer(2, KeyTransferability::Transferable)?,
        signer(30, KeyTransferability::NonTransferable)?,
    );
    let inception = InceptionBuilder::new(vec![key.verifier().clone()])
        .next_key_digests(vec![Digest::derive(
            DigestAlgorithm::Blake3_256,
            &next.verifier().qb64_bytes()?,
        )])
        .witnesses(vec![prefix(&witness)?])
        .witness_threshold(1)
        .prefix_derivation(PrefixDerivation::Blake3_256)
        .build()?;
    let identifier = inception.identifier().clone();
    let first = InteractionBuilder::new(identifier.clone(), inception.said(), 1).build()?;
    let second = InteractionBuilder::new(identifier.clone(), first.said(), 2).build()?;
    let third = InteractionBuilder::new(identifier.clone(), second.said(), 3).build()?;
    let receipt = ReceiptBuilder::new(identifier.clone(), 2, second.said()).build()?;
    let receipt = SignedMessageBuilder::new(receipt.serialized())
        .witness_signatures(vec![
            witness.sign_indexed(second.raw(), SignaturePlacement::both_lists(0))?,
        ])
        .build()?;
    let now = Timestamp::parse(STAMP)?;
    let replied = |route: ReplyRoute| -> Result<Message, Failure> {
        let reply = route.to_reply(now.clone())?;
        let couple = ReceiptCouple::new(witness.verifier().clone(), witness.sign_unindexed(reply.raw())?)?;
        let message = SignedMessageBuilder::new(reply.serialized())
            .receipt_couples(vec![couple])
            .build()?;
        Ok(Message::from_bytes(message.as_bytes())?)
    };
    let requester = signer(40, KeyTransferability::Transferable)?;
    let ask = |about: &IdentifierPrefix| -> Result<Message, Failure> {
        let query = QueryBuilder::new("ksn", now.clone())
            .query(QueryArguments::new(about.clone(), prefix(&witness)?).into_sad()?)
            .build()?;
        let message = SignedMessageBuilder::new(query.serialized())
            .controller_signatures(vec![
                requester.sign_indexed(query.raw(), SignaturePlacement::both_lists(0))?,
            ])
            .seal(SignatureSeal::Last {
                identifier: prefix(&requester)?,
            })
            .build()?;
        Ok(Message::from_bytes(message.as_bytes())?)
    };

    let path = scratch();
    let mut kevery = Kevery::with_store(RedbStore::create(&path)?);
    for message in [
        signed(&inception, &key, Some(&witness))?,
        signed(&first, &key, Some(&witness))?,
        signed(&second, &key, None)?,
        signed(&third, &key, Some(&witness))?,
        Message::from_bytes(receipt.as_bytes())?,
    ] {
        kevery.process(&message, &now)?;
    }
    let state = kevery.kever(&identifier)?.ok_or("no state")?.state()?;
    for message in [
        replied(ReplyRoute::KeyStateNotice {
            source: prefix(&witness)?,
            state: Box::new(state),
        })?,
        replied(ReplyRoute::LocationScheme(LocationScheme::new(
            prefix(&witness)?,
            Scheme::Http,
            "http://w.example/",
        )?))?,
        ask(&prefix(&requester)?)?,
    ] {
        kevery.process(&message, &now)?;
    }
    let store = kevery.into_store();
    store.record_duplicity(
        &identifier.qb64()?,
        1,
        &[Sighting {
            said: first.said().qb64()?,
            source: prefix(&witness)?.qb64()?,
            first_seen: now.clone(),
        }],
    )?;
    drop(store);
    let database = std::fs::read(&path)?;
    std::fs::remove_file(&path)?;
    Ok(Seed {
        database,
        identifier: identifier.qb64()?,
        query: ask(&identifier)?,
    })
}

/// Reads fuzz input a few bytes at a time.
struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn byte(&mut self) -> Option<u8> {
        let (&first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(first)
    }

    fn bytes(&mut self) -> Option<Vec<u8>> {
        let length = usize::from(self.byte()?).min(self.0.len());
        let (taken, rest) = self.0.split_at(length);
        self.0 = rest;
        Some(taken.to_vec())
    }
}

/// Replaces, mutates, removes or adds records as the input says.
fn corrupt(path: &Path, input: &mut Input<'_>, identifier: &str) -> Result<Vec<String>, redb::Error> {
    let database = Database::create(path)?;
    let transaction = database.begin_write()?;
    let mut keys = Vec::new();
    while let (Some(table), Some(mode), Some(pick)) = (input.byte(), input.byte(), input.byte()) {
        let name = TABLES
            .get(usize::from(table) % TABLES.len())
            .copied()
            .unwrap_or("kevers");
        let mut table = transaction.open_table(TableDefinition::<&str, &[u8]>::new(name))?;
        let held: Vec<(String, Vec<u8>)> = table
            .iter()?
            .map(|entry| entry.map(|(key, value)| (key.value().to_owned(), value.value().to_vec())))
            .collect::<Result<_, _>>()?;
        let chosen = held.get(usize::from(pick) % held.len().max(1)).cloned();
        let value = input.bytes().unwrap_or_default();
        match (mode % 5, chosen) {
            (0, Some((key, mut genuine))) => {
                let at = usize::from(pick) % genuine.len().max(1);
                if let Some(byte) = genuine.get_mut(at) {
                    *byte ^= value.first().copied().unwrap_or(0xff);
                }
                genuine.truncate(genuine.len().saturating_sub(value.len()));
                table.insert(key.as_str(), genuine.as_slice())?;
                keys.push(key);
            }
            (1, Some((key, _))) => {
                table.insert(key.as_str(), value.as_slice())?;
                keys.push(key);
            }
            (2, Some((key, _))) => {
                table.remove(key.as_str())?;
            }
            (3, _) => {
                let key = format!("{identifier}.{}", String::from_utf8_lossy(&value));
                table.insert(key.as_str(), value.as_slice())?;
                keys.push(key);
            }
            _ => {
                let key = String::from_utf8_lossy(&value).into_owned();
                table.insert(key.as_str(), value.as_slice())?;
                keys.push(key);
            }
        }
    }
    transaction.commit()?;
    Ok(keys)
}

/// Every read of the store traits.
fn read_everything(store: &RedbStore, identifier: &str, keys: &[String]) {
    let mut parts: Vec<Vec<&str>> = keys.iter().map(|key| key.split('.').collect()).collect();
    parts.push(vec![identifier, "0"]);
    for key in &parts {
        let part = |index: usize| key.get(index).copied().unwrap_or("");
        let number = u128::from_str_radix(part(1), 16).unwrap_or(0);
        let _ = store.kever(part(0));
        let _ = store.event(part(0), number);
        let _ = store.find_event(part(0), &mut |_| false);
        let _ = store.events(part(0));
        let _ = store.superseded(part(0));
        let _ = store.escrowed(part(0), part(1));
        let _ = store.key_state_notice(part(0), part(1));
        let _ = store.key_state_notices(part(0));
        let _ = store.end_role(part(0), part(1), part(2));
        let _ = store.end_roles(part(0));
        let _ = store.location(part(0), part(1));
        let _ = store.locations(part(0));
        let _ = store.observation(part(0), part(1), part(2));
        let _ = store.observations(part(1));
        let _ = store.escrowed_reply(part(0));
        let _ = store.duplicity(part(0));
    }
    for reason in REASONS {
        let _ = store.escrowed_for(reason);
    }
    let _ = store.escrowed_queries();
    let _ = store.escrowed_count();
    let _ = store.receipt_count();
    let _ = store.oobis();
    let _ = store.escrowed_replies();
}

fn run(seed: &Seed, data: &[u8]) -> Result<(), Failure> {
    let path = scratch();
    std::fs::write(&path, &seed.database)?;
    let mut input = Input(data);
    let keys = corrupt(&path, &mut input, &seed.identifier)?;
    let opened: Result<RedbStore, StoreError> = RedbStore::create(&path);
    if let Ok(mut store) = opened {
        read_everything(&store, &seed.identifier, &keys);
        let _ = store.next_arrival();
        let mut kevery = Kevery::with_store(store);
        let (now, later) = (Timestamp::parse(STAMP)?, Timestamp::parse(LATER)?);
        let _: Result<_, KelError> = kevery.process_escrows(&now);
        let _: Result<_, KelError> = kevery.process_escrow_delegables(&now);
        let _ = kevery.process(&seed.query, &now);
        let _ = kevery.take_answers();
        let _: Result<_, KelError> = kevery.expire_escrows_after(&later, &EscrowLifetimes::keripy());
        let mut store = kevery.into_store();
        let _ = store.expire_escrowed(&later);
    }
    std::fs::remove_file(&path)?;
    Ok(())
}

fuzz_target!(|data: &[u8]| {
    // Whatever is stored, reading it and running a Kevery over it never panics.
    let seed = SEED.get_or_init(|| match seed() {
        Ok(seed) => seed,
        Err(error) => panic!("no seed database: {error}"),
    });
    if let Err(error) = run(seed, data) {
        panic!("the scratch database failed: {error}");
    }
});
