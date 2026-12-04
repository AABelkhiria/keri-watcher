//! A corrupted record is an error for every read that meets it, and never a panic.

use std::error::Error;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use keri_cesr::crypto::digest::{Digest, DigestAlgorithm};
use keri_cesr::crypto::signer::{SignaturePlacement, Signer};
use keri_cesr::crypto::verifier::KeyTransferability;
use keri_kel::{Escrow, EscrowLifetimes, EscrowStore, KelStore, Kevery, ReceiptStore, ReplyStore};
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
use redb::{Database, ReadableTable, TableDefinition};

type Failure = Box<dyn Error>;

const STAMP: &str = "2021-01-01T00:00:00.000000+00:00";
const LATER: &str = "2021-01-01T02:00:00.000000+00:00";

static DATABASES: AtomicU32 = AtomicU32::new(0);

/// A database file of its own, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let number = DATABASES.fetch_add(1, Ordering::Relaxed);
        Self(std::env::temp_dir().join(format!("keri-store-redb-corrupt-{}-{number}.redb", std::process::id())))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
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

/// Identifiers the seeded database holds records for.
struct Seeded {
    identifier: String,
    witness: String,
    query: Message,
}

/// Fills a database with a record in most tables.
fn seed(scratch: &Scratch) -> Result<Seeded, Failure> {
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

    let mut kevery = Kevery::with_store(RedbStore::create(&scratch.0)?);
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
    assert_eq!(kevery.escrowed_event_count()?, 2);
    assert_eq!(kevery.waiting_receipt_count()?, 1);
    assert_eq!(kevery.escrowed_query_count()?, 1);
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
    Ok(Seeded {
        identifier: identifier.qb64()?,
        witness: prefix(&witness)?.qb64()?,
        query: ask(&identifier)?,
    })
}

/// What to write in place of the record held.
type Bad = fn(&[u8]) -> Vec<u8>;

const BAD: [(&str, Bad); 4] = [
    ("truncated", |genuine| {
        genuine.get(..genuine.len() / 2).unwrap_or_default().to_vec()
    }),
    ("empty", |_| Vec::new()),
    ("a number", |_| b"42".to_vec()),
    ("another kind of record", |_| {
        br#"{"d":"EAAA","i":"BAAA","dt":"2021"}"#.to_vec()
    }),
];

/// Replaces every value of `table`, or puts one at `key` when it holds none, with `bad`.
fn spoil(scratch: &Scratch, table: &str, key: &str, bad: Bad) -> Result<(), Failure> {
    let database = Database::create(&scratch.0)?;
    let transaction = database.begin_write()?;
    {
        let mut table = transaction.open_table(TableDefinition::<&str, &[u8]>::new(table))?;
        let mut held: Vec<(String, Vec<u8>)> = table
            .iter()?
            .map(|entry| entry.map(|(key, value)| (key.value().to_owned(), value.value().to_vec())))
            .collect::<Result<_, _>>()?;
        if held.is_empty() {
            held.push((key.to_owned(), br#"{"v":1}"#.to_vec()));
        }
        for (key, genuine) in held {
            table.insert(key.as_str(), bad(&genuine).as_slice())?;
        }
    }
    transaction.commit()?;
    Ok(())
}

#[test]
fn every_read_of_a_bad_record_fails_with_an_error() -> Result<(), Failure> {
    let now = Timestamp::parse(STAMP)?;
    let later = Timestamp::parse(LATER)?;
    let seeded_file = Scratch::new();
    let seeded = seed(&seeded_file)?;
    let genuine = std::fs::read(&seeded_file.0)?;
    let (identifier, witness) = (seeded.identifier.as_str(), seeded.witness.as_str());
    for (bad_name, bad) in BAD {
        for table in [
            "kevers", "kels", "sups", "escrows", "arrivals", "receipts", "ksns", "ends", "locs", "obvs", "rpes",
            "qnfs", "dups",
        ] {
            let scratch = Scratch::new();
            std::fs::write(&scratch.0, &genuine)?;
            let key = match table {
                "sups" => format!("{identifier}.{:032x}", 0),
                "ends" => format!("{identifier}.watcher.{witness}"),
                "obvs" => format!("{identifier}.{witness}.{identifier}"),
                _ => identifier.to_owned(),
            };
            spoil(&scratch, table, &key, bad)?;

            let mut store = RedbStore::create(&scratch.0)?;
            let read = match table {
                "kevers" => store.kever(identifier).is_err(),
                "kels" => store.events(identifier).is_err() && store.event(identifier, 0).is_err(),
                "sups" => store.superseded(identifier).is_err(),
                "escrows" => store.escrowed_for(Escrow::PartiallyWitnessed).is_err(),
                "arrivals" => store.next_arrival().is_err(),
                "receipts" => store.take_receipts().is_err(),
                "ksns" => store.key_state_notices(identifier).is_err(),
                "ends" => store.end_roles(identifier).is_err(),
                "locs" => store.locations(witness).is_err(),
                "obvs" => store.observations(witness).is_err(),
                "rpes" => store.escrowed_replies().is_err(),
                "qnfs" => store.escrowed_queries().is_err(),
                _ => store.duplicity(identifier).is_err(),
            };
            assert!(read, "{bad_name} in {table} was read back");

            let mut kevery = Kevery::with_store(store);
            let _ = kevery.process_escrows(&now);
            let _ = kevery.process_escrow_delegables(&now);
            let _ = kevery.process(&seeded.query, &now);
            let _ = kevery.expire_escrows_after(&later, &EscrowLifetimes::keripy());
            let _ = kevery.expire_escrows(&later);
        }
    }
    Ok(())
}
