//! A `Kevery` on the redb store behaves exactly as one on keri-kel's in-memory store: offered the
//! same messages in the same order, it reaches the same outcomes and holds the same state; and what
//! it holds is still there after the database is closed and opened again.

use std::error::Error;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use keri_cesr::crypto::digest::{Digest, DigestAlgorithm};
use keri_cesr::crypto::signer::{SignaturePlacement, Signer};
use keri_cesr::crypto::verifier::KeyTransferability;
use keri_cesr::sequence::SequenceNumber;
use keri_kel::{
    Escrow, EscrowLifetimes, EscrowStore, IngestError, KelError, Kevery, MemoryStore, Origin, Processed, Store,
};
use keri_protocol::attachment::{ReceiptCouple, SealSourceCouple, SignatureSeal, SignedMessageBuilder};
use keri_protocol::event::KeyEvent;
use keri_protocol::event::inception::InceptionBuilder;
use keri_protocol::event::interaction::InteractionBuilder;
use keri_protocol::event::query::{QueryArguments, QueryBuilder};
use keri_protocol::event::receipt::ReceiptBuilder;
use keri_protocol::event::reply::route::{LocationScheme, ReplyRoute, Scheme};
use keri_protocol::event::rotation::{RotationBuilder, RotationKind};
use keri_protocol::event::timestamp::Timestamp;
use keri_protocol::prefix::{IdentifierPrefix, PrefixDerivation};
use keri_protocol::said::Said;
use keri_protocol::serialization::Sad;
use keri_protocol::stream::Message;
use keri_store_redb::RedbStore;
use proptest::{prelude::*, test_runner::TestCaseError};

const STAMP: &str = "2021-01-01T00:00:00.000000+00:00";
const REASONS: [Escrow; 7] = [
    Escrow::OutOfOrder,
    Escrow::PartiallySigned,
    Escrow::PartiallyWitnessed,
    Escrow::PartiallyDelegated,
    Escrow::LikelyDuplicitous,
    Escrow::Misfit,
    Escrow::Delegable,
];

type Failure = Box<dyn Error>;

fn signer(seed: u8, transferability: KeyTransferability) -> Result<Signer, Failure> {
    Ok(Signer::from_seed(&[seed; 32], transferability)?)
}

fn prefix(signer: &Signer) -> Result<IdentifierPrefix, Failure> {
    Ok(IdentifierPrefix::from_qb64(&signer.verifier().qb64()?)?)
}

fn digest(signer: &Signer) -> Result<Digest, Failure> {
    Ok(Digest::derive(
        DigestAlgorithm::Blake3_256,
        &signer.verifier().qb64_bytes()?,
    ))
}

fn signed(event: &KeyEvent, key: &Signer, witnesses: &[(u32, &Signer)]) -> Result<Vec<u8>, Failure> {
    let mut builder = SignedMessageBuilder::new(event.serialized())
        .controller_signatures(vec![key.sign_indexed(event.raw(), SignaturePlacement::both_lists(0))?]);
    let signatures = witnesses
        .iter()
        .map(|(index, witness)| witness.sign_indexed(event.raw(), SignaturePlacement::both_lists(*index)))
        .collect::<Result<Vec<_>, _>>()?;
    if !signatures.is_empty() {
        builder = builder.witness_signatures(signatures);
    }
    Ok(builder.build()?.as_bytes().to_vec())
}

fn receipt(event: &KeyEvent, index: u32, witness: &Signer) -> Result<Vec<u8>, Failure> {
    let receipt = ReceiptBuilder::new(event.identifier().clone(), event.sequence_number(), event.said()).build()?;
    let signature = witness.sign_indexed(event.raw(), SignaturePlacement::both_lists(index))?;
    let message = SignedMessageBuilder::new(receipt.serialized())
        .witness_signatures(vec![signature])
        .build()?;
    Ok(message.as_bytes().to_vec())
}

/// Messages about one witnessed identifier, offered in random orders: its events with and without
/// witness signatures, witness receipts, a contradicting event, a recovery rotation, a key state
/// notice and a location from a witness, and a key state query.
struct Pool {
    identifiers: Vec<IdentifierPrefix>,
    raw: Vec<Vec<u8>>,
    messages: Vec<Message>,
}

fn pool() -> Result<Pool, Failure> {
    let keys = [
        signer(1, KeyTransferability::Transferable)?,
        signer(2, KeyTransferability::Transferable)?,
        signer(3, KeyTransferability::Transferable)?,
    ];
    let witnesses = [
        signer(30, KeyTransferability::NonTransferable)?,
        signer(31, KeyTransferability::NonTransferable)?,
    ];
    let [k0, k1, k2] = &keys;
    let [w0, w1] = &witnesses;
    let inception = InceptionBuilder::new(vec![k0.verifier().clone()])
        .next_key_digests(vec![digest(k1)?])
        .witnesses(vec![prefix(w0)?, prefix(w1)?])
        .witness_threshold(1)
        .prefix_derivation(PrefixDerivation::Blake3_256)
        .build()?;
    let identifier = inception.identifier().clone();
    let first = InteractionBuilder::new(identifier.clone(), inception.said(), 1).build()?;
    let second = InteractionBuilder::new(identifier.clone(), first.said(), 2).build()?;
    let mut anchor = Sad::new();
    anchor.insert("i", identifier.qb64()?)?;
    let contradicting = InteractionBuilder::new(identifier.clone(), inception.said(), 1)
        .anchors(vec![anchor])
        .build()?;
    let rotation = RotationBuilder::new(identifier.clone(), second.said(), 3, vec![k1.verifier().clone()])
        .next_key_digests(vec![digest(k2)?])
        .witnesses(vec![prefix(w0)?, prefix(w1)?])
        .witness_threshold(1)
        .build()?;
    let recovery = RotationBuilder::new(identifier.clone(), first.said(), 2, vec![k1.verifier().clone()])
        .next_key_digests(vec![digest(k2)?])
        .witnesses(vec![prefix(w0)?, prefix(w1)?])
        .witness_threshold(1)
        .build()?;

    let now = Timestamp::parse(STAMP)?;
    let mut scratch = Kevery::new();
    scratch.process(&Message::from_bytes(&signed(&inception, k0, &[(0, w0)])?)?, &now)?;
    let state = scratch.kever(&identifier)?.ok_or("no state")?.state()?;
    let notice = ReplyRoute::KeyStateNotice {
        source: prefix(w0)?,
        state: Box::new(state),
    }
    .to_reply(now.clone())?;
    let location = ReplyRoute::LocationScheme(LocationScheme::new(prefix(w0)?, Scheme::Http, "http://w0.example/")?)
        .to_reply(now.clone())?;
    let couple = |raw: &[u8]| -> Result<ReceiptCouple, Failure> {
        Ok(ReceiptCouple::new(w0.verifier().clone(), w0.sign_unindexed(raw)?)?)
    };
    let replied = |reply: &keri_protocol::event::reply::ReplyMessage| -> Result<Vec<u8>, Failure> {
        let message = SignedMessageBuilder::new(reply.serialized())
            .receipt_couples(vec![couple(reply.raw())?])
            .build()?;
        Ok(message.as_bytes().to_vec())
    };
    let requester = signer(40, KeyTransferability::Transferable)?;
    let query = QueryBuilder::new("ksn", now)
        .query(QueryArguments::new(identifier.clone(), prefix(w0)?).into_sad()?)
        .build()?;
    let asked = SignedMessageBuilder::new(query.serialized())
        .controller_signatures(vec![
            requester.sign_indexed(query.raw(), SignaturePlacement::both_lists(0))?,
        ])
        .seal(SignatureSeal::Last {
            identifier: prefix(&requester)?,
        })
        .build()?;

    let raw = vec![
        signed(&inception, k0, &[])?,
        signed(&inception, k0, &[(0, w0)])?,
        receipt(&inception, 1, w1)?,
        signed(&first, k0, &[])?,
        receipt(&first, 0, w0)?,
        signed(&second, k0, &[(1, w1)])?,
        signed(&contradicting, k0, &[(0, w0)])?,
        signed(&rotation, k1, &[(0, w0)])?,
        signed(&recovery, k1, &[(1, w1)])?,
        replied(&notice)?,
        replied(&location)?,
        asked.as_bytes().to_vec(),
    ];
    Ok(Pool {
        identifiers: vec![identifier, prefix(w0)?, prefix(w1)?],
        messages: parsed(&raw)?,
        raw,
    })
}

fn parsed(raw: &[Vec<u8>]) -> Result<Vec<Message>, Failure> {
    raw.iter().map(|bytes| Ok(Message::from_bytes(bytes)?)).collect()
}

/// Everything a `Kevery` holds that a caller can see, for comparing two of them.
fn held<S: Store>(kevery: &mut Kevery<S>, identifiers: &[IdentifierPrefix]) -> Result<String, Failure> {
    let mut seen = Vec::new();
    for identifier in identifiers {
        seen.push(format!("{:?}", kevery.kever(identifier)?));
        for sequence_number in 0..5 {
            seen.push(format!("{:?}", kevery.logged(identifier, sequence_number)?));
            seen.push(format!("{:?}", kevery.fully_witnessed(identifier, sequence_number)?));
        }
        seen.push(format!("{:?}", kevery.superseded(identifier)?));
        let mut notices = kevery.key_state_notices(identifier)?;
        notices.sort_by_cached_key(|(source, _)| source.qb64().unwrap_or_default());
        seen.push(format!("{notices:?}"));
        seen.push(format!("{:?}", kevery.locations(identifier)?));
    }
    for reason in REASONS {
        let mut escrowed = kevery.store().escrowed_for(reason)?;
        escrowed.sort_by(|left, right| (&left.0, &left.1).cmp(&(&right.0, &right.1)));
        seen.push(format!("{reason:?} {escrowed:?}"));
    }
    seen.push(format!("{:?}", kevery.store().escrowed_replies()?));
    seen.push(format!("{:?}", kevery.store().escrowed_queries()?));
    let mut oobis = kevery.oobis()?;
    oobis.sort();
    seen.push(format!(
        "{} {} {} {} {oobis:?} {:?}",
        kevery.escrowed_event_count()?,
        kevery.waiting_receipt_count()?,
        kevery.escrowed_reply_count()?,
        kevery.escrowed_query_count()?,
        kevery.take_answers()
    ));
    Ok(seen.join("\n"))
}

/// Offers the same messages to both, comparing outcomes and what is held after each.
fn compare(order: &[usize], pool: &Pool) -> Result<(), Failure> {
    let now = Timestamp::parse(STAMP)?;
    let mut memory = Kevery::with_store(MemoryStore::new());
    let mut redb = Kevery::with_store(RedbStore::in_memory()?);
    for index in order {
        let Some(message) = pool.messages.get(*index) else {
            continue;
        };
        let expected = format!("{:?}", memory.process(message, &now));
        assert_eq!(format!("{:?}", redb.process(message, &now)), expected);
        assert_eq!(redb.process_escrows(&now)?, memory.process_escrows(&now)?);
        assert_eq!(
            held(&mut redb, &pool.identifiers)?,
            held(&mut memory, &pool.identifiers)?
        );
    }
    Ok(())
}

#[test]
fn the_whole_pool_in_order() -> Result<(), Failure> {
    let pool = pool()?;
    let order: Vec<usize> = (0..pool.messages.len()).collect();
    compare(&order, &pool)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Whatever the order, the redb store and the in-memory store agree after every message.
    #[test]
    fn any_order_agrees(order in prop::collection::vec(0_usize..12, 0..30)) {
        let pool = pool().map_err(|error| TestCaseError::fail(error.to_string()))?;
        compare(&order, &pool).map_err(|error| TestCaseError::fail(error.to_string()))?;
    }
}

static DATABASES: AtomicU32 = AtomicU32::new(0);

/// A database file of its own, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let number = DATABASES.fetch_add(1, Ordering::Relaxed);
        Self(std::env::temp_dir().join(format!("keri-store-redb-{}-{number}.redb", std::process::id())))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[test]
fn what_is_held_survives_closing_the_database() -> Result<(), Failure> {
    let pool = pool()?;
    let now = Timestamp::parse(STAMP)?;
    let scratch = Scratch::new();
    let (first, rest) = pool.messages.split_at(6);
    let mut memory = Kevery::new();
    let mut redb = Kevery::with_store(RedbStore::create(&scratch.0)?);
    for message in first {
        memory.process(message, &now)?;
        memory.process_escrows(&now)?;
        redb.process(message, &now)?;
        redb.process_escrows(&now)?;
    }
    let before = held(&mut memory, &pool.identifiers)?;
    assert_eq!(held(&mut redb, &pool.identifiers)?, before);
    drop(redb);

    let mut reopened = Kevery::with_store(RedbStore::create(&scratch.0)?);
    assert_eq!(held(&mut reopened, &pool.identifiers)?, before);
    for message in rest {
        let expected = format!("{:?}", memory.process(message, &now));
        assert_eq!(format!("{:?}", reopened.process(message, &now)), expected);
        assert_eq!(reopened.process_escrows(&now)?, memory.process_escrows(&now)?);
    }
    assert_eq!(
        held(&mut reopened, &pool.identifiers)?,
        held(&mut memory, &pool.identifiers)?
    );
    Ok(())
}

/// The pool exercises the store: offered in order, and in an order where the notice is kept and the
/// recovery supersedes an event, the redb store accepts, escrows, receipts, keeps aside, keeps and
/// refuses replies, and answers.
#[test]
fn the_pool_exercises_the_store() -> Result<(), Failure> {
    let pool = pool()?;
    let now = Timestamp::parse(STAMP)?;
    let outcomes = |order: &[usize]| -> Result<(Vec<String>, Kevery<RedbStore>), Failure> {
        let mut kevery = Kevery::with_store(RedbStore::in_memory()?);
        let mut outcomes = Vec::new();
        for index in order {
            let message = pool.messages.get(*index).ok_or("no message")?;
            outcomes.push(format!("{:?}", kevery.process(message, &now)));
            kevery.process_escrows(&now)?;
        }
        Ok((outcomes, kevery))
    };
    let (in_order, _) = outcomes(&(0..pool.messages.len()).collect::<Vec<_>>())?;
    assert_eq!(
        in_order,
        [
            "Ok(Escrowed(PartiallyWitnessed))",
            "Ok(Accepted)",
            "Ok(Receipted)",
            "Ok(Escrowed(PartiallyWitnessed))",
            "Ok(Escrowed(UnverifiedReceipt))",
            "Ok(Accepted)",
            "Ok(Escrowed(LikelyDuplicitous))",
            "Ok(Accepted)",
            "Ok(Escrowed(LikelyDuplicitous))",
            "Err(StaleKeyState)",
            "Ok(LocationAccepted)",
            "Ok(Answered)",
        ]
    );
    let (recovered, kevery) = outcomes(&[1, 9, 3, 4, 5, 8])?;
    assert_eq!(
        recovered,
        [
            "Ok(Accepted)",
            "Ok(KeyStateAccepted)",
            "Ok(Escrowed(PartiallyWitnessed))",
            "Ok(Escrowed(UnverifiedReceipt))",
            "Ok(Accepted)",
            "Ok(Accepted)",
        ]
    );
    let identifier = pool.identifiers.first().ok_or("no identifier")?;
    assert_eq!(
        kevery.superseded(identifier)?.len(),
        1,
        "the recovery superseded an event"
    );
    Ok(())
}

/// What a test may do besides offering a message.
#[derive(Clone, Copy, Debug)]
enum Act {
    /// Offers a message from its origin, then processes escrows.
    Offer(usize),
    /// Approves a delegation with a delegating event.
    Approve(usize),
    /// Processes the events waiting for approval.
    Delegables,
    /// Drops what outlived its escrow's lifetime.
    Expire,
}

/// A delegation approval: the delegated event and the delegating event named for it.
struct Approval {
    identifier: IdentifierPrefix,
    sequence_number: u128,
    said: Said,
    source: SealSourceCouple,
}

/// An owned delegator, its delegate and a remote identifier, with approvals; the last two
/// approvals name events that do not anchor the delegate.
struct LocalPool {
    owned: IdentifierPrefix,
    identifiers: Vec<IdentifierPrefix>,
    offers: Vec<(Vec<u8>, Origin)>,
    approvals: Vec<Approval>,
}

fn seal(event: &KeyEvent) -> Result<Sad, Failure> {
    let mut seal = Sad::new();
    seal.insert("i", event.identifier().qb64()?)?;
    seal.insert("s", format!("{:x}", event.sequence_number()))?;
    seal.insert("d", event.said().qb64()?)?;
    Ok(seal)
}

fn local_pool() -> Result<LocalPool, Failure> {
    let remote = pool()?;
    let [k10, k11, k12, k13, k14] = [10, 11, 12, 13, 14].map(|seed| signer(seed, KeyTransferability::Transferable));
    let (k10, k11, k12, k13, k14) = (k10?, k11?, k12?, k13?, k14?);
    let w0 = signer(30, KeyTransferability::NonTransferable)?;
    let delegator = InceptionBuilder::new(vec![k10.verifier().clone()])
        .next_key_digests(vec![digest(&k14)?])
        .witnesses(vec![prefix(&w0)?])
        .witness_threshold(1)
        .prefix_derivation(PrefixDerivation::Blake3_256)
        .build()?;
    let owned = delegator.identifier().clone();
    let delegated = InceptionBuilder::new(vec![k11.verifier().clone()])
        .next_key_digests(vec![digest(&k12)?])
        .delegator(owned.clone())
        .prefix_derivation(PrefixDerivation::Blake3_256)
        .build()?;
    let delegate = delegated.identifier().clone();
    let rotation = RotationBuilder::new(delegate.clone(), delegated.said(), 1, vec![k12.verifier().clone()])
        .kind(RotationKind::Delegated)
        .next_key_digests(vec![digest(&k13)?])
        .build()?;
    let first = InteractionBuilder::new(owned.clone(), delegator.said(), 1)
        .anchors(vec![seal(&delegated)?])
        .build()?;
    let second = InteractionBuilder::new(owned.clone(), first.said(), 2)
        .anchors(vec![seal(&rotation)?])
        .build()?;
    let approval = |event: &KeyEvent, anchoring: &KeyEvent| Approval {
        identifier: event.identifier().clone(),
        sequence_number: event.sequence_number(),
        said: event.said(),
        source: SealSourceCouple::new(SequenceNumber::new(anchoring.sequence_number()), anchoring.said()),
    };
    let mut offers = vec![
        (signed(&delegator, &k10, &[])?, Origin::Local),
        (signed(&delegator, &k10, &[])?, Origin::Remote),
        (signed(&first, &k10, &[])?, Origin::Local),
        (signed(&first, &k10, &[])?, Origin::Remote),
        (signed(&second, &k10, &[])?, Origin::Local),
        (receipt(&delegator, 0, &w0)?, Origin::Remote),
        (signed(&delegated, &k11, &[])?, Origin::Local),
        (signed(&delegated, &k11, &[])?, Origin::Remote),
        (signed(&rotation, &k12, &[])?, Origin::Local),
    ];
    offers.extend(remote.raw.into_iter().map(|raw| (raw, Origin::Remote)));
    let mut identifiers = remote.identifiers;
    identifiers.extend([owned.clone(), delegate]);
    Ok(LocalPool {
        owned,
        identifiers,
        offers,
        approvals: vec![
            approval(&delegated, &first),
            approval(&rotation, &second),
            approval(&delegated, &second),
            approval(&delegated, &delegator),
        ],
    })
}

impl LocalPool {
    fn act(&self, choice: usize) -> Act {
        let offers = self.offers.len();
        let delegables = offers + self.approvals.len();
        match choice {
            _ if choice < offers => Act::Offer(choice),
            _ if choice < delegables => Act::Approve(choice - offers),
            _ if choice == delegables => Act::Delegables,
            _ => Act::Expire,
        }
    }

    fn kevery<S: Store>(&self, store: S) -> Kevery<S> {
        Kevery::with_store(store).owning([self.owned.clone()])
    }
}

/// `seconds` after [`STAMP`], within its day.
fn at(seconds: u64) -> Result<Timestamp, Failure> {
    let seconds = seconds.min(86_399);
    Ok(Timestamp::parse(&format!(
        "2021-01-01T{:02}:{:02}:{:02}.000000+00:00",
        seconds / 3600,
        seconds % 3600 / 60,
        seconds % 60
    ))?)
}

/// Does `act` to `kevery` at `now`, giving what became of it as text.
fn perform<S: Store>(
    kevery: &mut Kevery<S>,
    pool: &LocalPool,
    act: Act,
    now: &Timestamp,
    lifetimes: &EscrowLifetimes,
) -> Result<String, Failure> {
    Ok(match act {
        Act::Offer(index) => {
            let (raw, origin) = pool.offers.get(index).ok_or("no offer")?;
            let outcome = format!("{:?}", kevery.process_from(&Message::from_bytes(raw)?, *origin, now));
            format!("{outcome} {}", kevery.process_escrows(now)?)
        }
        Act::Approve(index) => {
            let approval = pool.approvals.get(index).ok_or("no approval")?;
            format!(
                "{:?}",
                kevery.approve_delegation(
                    &approval.identifier,
                    approval.sequence_number,
                    &approval.said,
                    approval.source
                )?
            )
        }
        Act::Delegables => format!("{:?}", kevery.process_escrow_delegables(now)?),
        Act::Expire => format!("{:?}", kevery.expire_escrows_after(now, lifetimes)?),
    })
}

/// Does the same acts to both stores, comparing outcomes and state after each; the redb database
/// is reopened before act `reopen` and at the end.
fn compare_local(
    pool: &LocalPool,
    steps: &[(usize, u64)],
    lifetimes: &EscrowLifetimes,
    reopen: usize,
) -> Result<(Vec<String>, Kevery<MemoryStore>), Failure> {
    let scratch = Scratch::new();
    let mut memory = pool.kevery(MemoryStore::new());
    let mut redb = pool.kevery(RedbStore::create(&scratch.0)?);
    let mut elapsed = 0;
    let mut outcomes = Vec::new();
    for (step, (choice, advance)) in steps.iter().enumerate() {
        if step == reopen {
            drop(redb);
            redb = pool.kevery(RedbStore::create(&scratch.0)?);
        }
        elapsed += advance;
        let now = at(elapsed)?;
        let act = pool.act(*choice);
        let expected = perform(&mut memory, pool, act, &now, lifetimes)?;
        assert_eq!(perform(&mut redb, pool, act, &now, lifetimes)?, expected, "{act:?}");
        let held_here = held(&mut memory, &pool.identifiers)?;
        assert_eq!(held(&mut redb, &pool.identifiers)?, held_here, "{act:?}");
        outcomes.push(expected);
    }
    drop(redb);
    let mut reopened = pool.kevery(RedbStore::create(&scratch.0)?);
    assert_eq!(
        held(&mut reopened, &pool.identifiers)?,
        held(&mut memory, &pool.identifiers)?
    );
    Ok((outcomes, memory))
}

fn lifetime() -> impl Strategy<Value = Option<u64>> {
    prop::sample::select(vec![None, Some(0), Some(60), Some(600), Some(1200), Some(3600)])
}

fn lifetimes() -> impl Strategy<Value = EscrowLifetimes> {
    prop::collection::vec(lifetime(), 10).prop_map(|chosen| {
        let mut lifetimes = EscrowLifetimes::keripy();
        let mut chosen = chosen.into_iter();
        for field in [
            &mut lifetimes.out_of_order,
            &mut lifetimes.partially_signed,
            &mut lifetimes.partially_witnessed,
            &mut lifetimes.partially_delegated,
            &mut lifetimes.likely_duplicitous,
            &mut lifetimes.delegable,
            &mut lifetimes.misfit,
            &mut lifetimes.receipts,
            &mut lifetimes.replies,
            &mut lifetimes.queries,
        ] {
            *field = chosen.next().flatten();
        }
        lifetimes
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Both stores agree after every act and after reopening.
    #[test]
    fn local_mode_agrees(
        steps in prop::collection::vec((0_usize..=EXPIRE, prop::sample::select(vec![0_u64, 0, 30, 400, 1300])), 0..40),
        lifetimes in lifetimes(),
        reopen in 0_usize..40,
    ) {
        let run = || -> Result<(), Failure> {
            compare_local(&local_pool()?, &steps, &lifetimes, reopen)?;
            Ok(())
        };
        run().map_err(|error| TestCaseError::fail(error.to_string()))?;
    }
}

/// Choices of [`LocalPool::act`].
const OWNED_INCEPTION: usize = 0;
const OWNED_INCEPTION_FROM_ELSEWHERE: usize = 1;
const ANCHORING_INCEPTION: usize = 2;
const ANCHORING_ROTATION: usize = 4;
const OWNED_RECEIPT: usize = 5;
const DELEGATED_INCEPTION: usize = 6;
const DELEGATED_INCEPTION_FROM_ELSEWHERE: usize = 7;
const DELEGATED_ROTATION: usize = 8;
const REMOTE_INCEPTION_UNWITNESSED: usize = 9;
const REMOTE_FIRST: usize = 12;
const APPROVE_INCEPTION: usize = 21;
const APPROVE_ROTATION: usize = 22;
const APPROVE_WRONGLY: usize = 23;
const DELEGABLES: usize = 25;
const EXPIRE: usize = 26;

fn escrowed(kevery: &Kevery<MemoryStore>, reason: Escrow) -> Result<usize, Failure> {
    Ok(kevery.store().escrowed_for(reason)?.len())
}

/// Owned events are logged locally and misfits remotely; an approval releases the delegate.
#[test]
fn the_local_pool_exercises_the_store() -> Result<(), Failure> {
    let pool = local_pool()?;
    assert!(matches!(pool.act(DELEGABLES), Act::Delegables));
    assert!(matches!(pool.act(EXPIRE), Act::Expire));
    let steps: Vec<(usize, u64)> = [
        OWNED_INCEPTION_FROM_ELSEWHERE,
        OWNED_INCEPTION,
        DELEGATED_INCEPTION,
        DELEGATED_INCEPTION_FROM_ELSEWHERE,
        DELEGABLES,
        ANCHORING_INCEPTION,
        APPROVE_INCEPTION,
        OWNED_RECEIPT,
        DELEGABLES,
        DELEGATED_ROTATION,
        ANCHORING_ROTATION,
        APPROVE_ROTATION,
        DELEGABLES,
        REMOTE_FIRST,
    ]
    .into_iter()
    .map(|choice| (choice, 0))
    .collect();
    // Reopened between the approval and the pass that releases it.
    let (outcomes, kevery) = compare_local(&pool, &steps, &EscrowLifetimes::keripy(), 7)?;
    assert_eq!(
        outcomes,
        [
            "Ok(Escrowed(Misfit)) 0",
            "Ok(Accepted) 0",
            "Ok(Escrowed(Delegable)) 0",
            "Ok(Escrowed(Misfit)) 0",
            "0",
            "Ok(Accepted) 0",
            "true",
            "Ok(Receipted) 0",
            "1",
            "Ok(Escrowed(Delegable)) 0",
            "Ok(Accepted) 0",
            "true",
            "1",
            "Ok(Escrowed(OutOfOrder)) 0",
        ]
    );
    let delegate = pool.identifiers.last().ok_or("no delegate")?;
    assert_eq!(kevery.kever(delegate)?.map(|kever| kever.sequence_number()), Some(1));
    assert!(
        kevery
            .logged(delegate, 1)?
            .is_some_and(|logged| logged.delegation().is_some())
    );
    assert!(kevery.fully_witnessed(&pool.owned, 0)?);
    assert!(!kevery.fully_witnessed(&pool.owned, 1)?);
    assert_eq!(escrowed(&kevery, Escrow::Delegable)?, 0);
    Ok(())
}

/// An approval naming an event not yet held sends the delegate to the partially delegated escrow.
#[test]
fn an_approval_naming_another_event_waits_as_partially_delegated() -> Result<(), Failure> {
    let pool = local_pool()?;
    let steps: Vec<(usize, u64)> = [
        OWNED_INCEPTION,
        ANCHORING_INCEPTION,
        DELEGATED_INCEPTION,
        APPROVE_WRONGLY,
        DELEGABLES,
    ]
    .into_iter()
    .map(|choice| (choice, 0))
    .collect();
    let (outcomes, kevery) = compare_local(&pool, &steps, &EscrowLifetimes::keripy(), 4)?;
    assert_eq!(
        outcomes,
        [
            "Ok(Accepted) 0",
            "Ok(Accepted) 0",
            "Ok(Escrowed(Delegable)) 0",
            "true",
            "0"
        ]
    );
    assert_eq!(escrowed(&kevery, Escrow::Delegable)?, 0);
    assert_eq!(escrowed(&kevery, Escrow::PartiallyDelegated)?, 1);
    Ok(())
}

/// Some escrows outlive a clock step and others do not.
#[test]
fn expiry_drops_by_reason() -> Result<(), Failure> {
    let pool = local_pool()?;
    let steps = [
        (OWNED_INCEPTION_FROM_ELSEWHERE, 0),
        (DELEGATED_INCEPTION, 0),
        (REMOTE_FIRST, 0),
        (REMOTE_INCEPTION_UNWITNESSED, 0),
        (EXPIRE, 1300),
    ];
    let (outcomes, kevery) = compare_local(&pool, &steps, &EscrowLifetimes::keripy(), 4)?;
    assert_eq!(outcomes.last().map(String::as_str), Some("2"));
    assert_eq!(escrowed(&kevery, Escrow::Misfit)?, 1);
    assert_eq!(escrowed(&kevery, Escrow::PartiallyWitnessed)?, 1);
    assert_eq!(escrowed(&kevery, Escrow::Delegable)?, 0);
    assert_eq!(escrowed(&kevery, Escrow::OutOfOrder)?, 0);
    Ok(())
}

/// Offers each message, then runs the escrow passes, as ingesting a stream does.
fn one_by_one<S: Store>(
    kevery: &mut Kevery<S>,
    messages: &[Message],
    origin: Origin,
    now: &Timestamp,
) -> Result<(Vec<Result<Processed, KelError>>, usize), Failure> {
    let outcomes = messages
        .iter()
        .map(|message| kevery.process_from(message, origin, now))
        .collect();
    let released = kevery.process_escrows(now)? + kevery.process_escrow_delegables(now)?;
    Ok((outcomes, released))
}

/// Ingests a stream on one store and offers its messages one by one on the other.
fn compare_ingest(pool: &LocalPool, order: &[usize], origin: Origin, ingest_on_redb: bool) -> Result<(), Failure> {
    let now = Timestamp::parse(STAMP)?;
    let raw: Vec<Vec<u8>> = order
        .iter()
        .filter_map(|index| pool.offers.get(*index).map(|(raw, _)| raw.clone()))
        .collect();
    let messages = parsed(&raw)?;
    let stream = raw.concat();
    let scratch = Scratch::new();
    let mut memory = pool.kevery(MemoryStore::new());
    let mut redb = pool.kevery(RedbStore::create(&scratch.0)?);
    let (ingested, (outcomes, released)) = if ingest_on_redb {
        (
            redb.ingest(&stream, origin, &now),
            one_by_one(&mut memory, &messages, origin, &now)?,
        )
    } else {
        (
            memory.ingest(&stream, origin, &now),
            one_by_one(&mut redb, &messages, origin, &now)?,
        )
    };
    if stream.is_empty() {
        assert!(matches!(ingested, Err(IngestError::Stream { .. })));
    } else {
        let ingested = ingested?;
        assert_eq!(ingested.messages(), messages.len());
        assert_eq!(ingested.released(), released);
        assert_eq!(ingested.unhandled().len(), 0);
        for outcome in outcomes.iter().filter_map(|outcome| outcome.as_ref().ok()) {
            let count = outcomes
                .iter()
                .filter(|other| matches!(other, Ok(seen) if seen == outcome))
                .count();
            assert_eq!(ingested.count(*outcome), count, "{outcome:?}");
        }
        let refused: Vec<String> = ingested
            .refused()
            .iter()
            .map(|refused| format!("{} {:?}", refused.index(), refused.error()))
            .collect();
        let expected: Vec<String> = outcomes
            .iter()
            .enumerate()
            .filter_map(|(index, outcome)| outcome.as_ref().err().map(|error| format!("{index} {error:?}")))
            .collect();
        assert_eq!(refused, expected);
    }
    let held_here = held(&mut memory, &pool.identifiers)?;
    assert_eq!(held(&mut redb, &pool.identifiers)?, held_here);
    drop(redb);
    let mut reopened = pool.kevery(RedbStore::create(&scratch.0)?);
    assert_eq!(
        held(&mut reopened, &pool.identifiers)?,
        held(&mut memory, &pool.identifiers)?
    );
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// A stream ingested whole ends where its messages offered one by one do.
    #[test]
    fn ingest_agrees_with_one_by_one(
        order in prop::collection::vec(0_usize..21, 0..30),
        local in any::<bool>(),
        ingest_on_redb in any::<bool>(),
    ) {
        let origin = if local { Origin::Local } else { Origin::Remote };
        let run = || compare_ingest(&local_pool()?, &order, origin, ingest_on_redb);
        run().map_err(|error| TestCaseError::fail(error.to_string()))?;
    }
}

#[test]
fn the_whole_local_pool_ingested() -> Result<(), Failure> {
    let pool = local_pool()?;
    let order: Vec<usize> = (0..pool.offers.len()).collect();
    for origin in [Origin::Local, Origin::Remote] {
        for ingest_on_redb in [true, false] {
            compare_ingest(&pool, &order, origin, ingest_on_redb)?;
        }
    }
    Ok(())
}
