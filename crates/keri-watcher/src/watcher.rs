//! What the watcher does with what it is sent: every message goes through a keri-kel [`Kevery`]
//! on the redb store, and queries are answered from what it holds.
//!
//! A message keri-kel refuses is logged and skipped; the rest of the stream is still processed.
//! Escrows are processed after each stream, and swept by [`Watcher::sweep`]. A query answered only
//! once its escrow is processed has no one to send the answer to yet, so the answer is logged and
//! dropped.

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use keri_kel::{Answer, KelError, Kevery, Processed};
use keri_protocol::attachment::SignedMessageBuilder;
use keri_protocol::event::Timestamp;
use keri_protocol::event::key_state::KeyStateRecord;
use keri_protocol::event::kind::EventKind;
use keri_protocol::event::reply::ReplyMessage;
use keri_protocol::event::reply::route::{EndRole, LocationScheme, ReplyRoute, Role, RouteAction, Scheme};
use keri_protocol::prefix::IdentifierPrefix;
use keri_protocol::said::Said;
use keri_protocol::stream::{Message, parse_stream};
use keri_store_redb::{RedbStore, Sighting};
use tracing::{debug, info};

use crate::config::Config;
use crate::error::WatcherError;
use crate::identity::Identity;
use crate::status::{Counter, Health, Held, Status};

/// Where the watcher reads the time from.
pub type Clock = Box<dyn Fn() -> SystemTime + Send + Sync>;

/// Reads the system clock.
#[must_use]
pub fn system_clock() -> SystemTime {
    SystemTime::now()
}

/// What became of the messages in a stream.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Ingested {
    /// Messages keri-kel accepted, escrowed or found duplicate.
    pub processed: usize,
    /// Messages keri-kel refused.
    pub refused: usize,
    /// Processed messages left waiting in escrow.
    pub escrowed: usize,
    /// Escrowed messages processed after the stream.
    pub unescrowed: usize,
}

impl Ingested {
    /// Whether the stream brought anything the watcher now holds: a message accepted or already
    /// held, or one released from escrow.
    #[must_use]
    pub const fn took_any(&self) -> bool {
        self.processed > self.escrowed || self.unescrowed > 0
    }
}

/// What a sweep of the escrows did.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Swept {
    /// Escrowed events, receipts, replies and queries dropped for having waited too long.
    pub expired: usize,
    /// Escrowed events accepted.
    pub unescrowed: usize,
}

/// What a query is answered with.
#[derive(Debug)]
pub enum QueryOutcome {
    /// The answer, as a CESR stream: the replayed events, or a key state notice signed by the
    /// watcher.
    Answered(Vec<u8>),
    /// The log does not hold what the query asks for yet.
    NotFound,
    /// The query asks for a mailbox, which the watcher does not serve.
    Mailbox,
    /// keri-kel refused the query.
    Refused(KelError),
}

/// What the watcher holds of an identifier: its latest sequence number, and its witnesses with the
/// URL each can be reached at, when one is known.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Witnessed {
    /// The latest sequence number accepted.
    pub sequence_number: u128,
    /// The current witnesses, each with its `https` URL, else its `http` one.
    pub witnesses: Vec<(IdentifierPrefix, Option<String>)>,
}

/// What became of a witness's key state notice.
#[derive(Debug)]
pub enum Notice {
    /// It was kept: the witness reports this state.
    Accepted(Box<KeyStateRecord>),
    /// It is not a single `/ksn/{witness}` reply from that witness about that identifier.
    Unexpected,
    /// The witness reports this state, whose latest event is not the one the watcher holds at
    /// that sequence number; keri-kel did not keep it.
    Contradicting(Box<KeyStateRecord>),
    /// keri-kel did not keep it.
    Refused(KelError),
}

/// A watcher: its identity, the URLs it announces, its key event logs, and its clock.
pub struct Watcher {
    identity: Identity,
    locations: Vec<(Scheme, String)>,
    kevery: Mutex<Kevery<RedbStore>>,
    clock: Clock,
    status: Status,
}

impl Watcher {
    /// Opens the watcher `config` describes: its identity and its database, both created on first
    /// start.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Identity::load_or_create`], [`Config::locations`] and
    /// [`Config::trust`], and [`WatcherError::Store`] when the database cannot be opened.
    pub fn open(config: &Config) -> Result<Self, WatcherError> {
        let identity = Identity::load_or_create(&config.identity_path())?;
        let locations = config.locations()?;
        let store = RedbStore::create(&config.database).map_err(|source| WatcherError::Store { source })?;
        let kevery = Kevery::with_store(store).trusting(config.trust()?);
        Ok(Self::new(identity, kevery, Box::new(system_clock)).announcing(locations))
    }

    /// Makes a watcher of an identity, a [`Kevery`] and a clock, announcing no URL.
    #[must_use]
    pub fn new(identity: Identity, kevery: Kevery<RedbStore>, clock: Clock) -> Self {
        Self {
            identity,
            locations: Vec::new(),
            kevery: Mutex::new(kevery),
            clock,
            status: Status::new(),
        }
    }

    /// Announces these URLs in the watcher's OOBI, each with its scheme.
    #[must_use]
    pub fn announcing(mut self, locations: Vec<(Scheme, String)>) -> Self {
        self.locations = locations;
        self
    }

    /// Returns the watcher's identity.
    #[must_use]
    pub const fn identity(&self) -> &Identity {
        &self.identity
    }

    /// Processes every message in a CESR stream, then the escrows.
    ///
    /// # Errors
    ///
    /// Returns [`WatcherError::Stream`] when `stream` is not a CESR stream, and
    /// [`WatcherError::Kel`] when keri-kel fails for a reason other than refusing a message.
    pub fn ingest(&self, stream: &[u8]) -> Result<Ingested, WatcherError> {
        let messages = parse_stream(stream).map_err(|source| WatcherError::Stream { source })?;
        let now = self.now()?;
        let mut kevery = self.kevery();
        let mut ingested = Ingested::default();
        for message in &messages {
            match kevery.process(message, &now) {
                Ok(processed) => {
                    debug!(said = message.event().said(), ?processed, "processed");
                    ingested.processed += 1;
                    if matches!(processed, Processed::Escrowed(_)) {
                        ingested.escrowed += 1;
                    }
                }
                Err(error @ KelError::Store { .. }) => return Err(WatcherError::kel(error)),
                Err(error) => {
                    debug!(said = message.event().said(), %error, "refused");
                    ingested.refused += 1;
                }
            }
        }
        ingested.unescrowed = kevery.process_escrows(&now).map_err(WatcherError::kel)?;
        drop_answers(&mut kevery);
        self.status.count(Counter::Processed, count(ingested.processed));
        self.status.count(Counter::Refused, count(ingested.refused));
        Ok(ingested)
    }

    /// Answers one query.
    ///
    /// # Errors
    ///
    /// Returns [`WatcherError::Stream`] when `stream` is not a CESR stream,
    /// [`WatcherError::NotAQuery`] when it is not a single query, [`WatcherError::Kel`] when
    /// keri-kel fails for a reason other than refusing it, and [`WatcherError::Answer`] when the
    /// answer cannot be written.
    pub fn query(&self, stream: &[u8]) -> Result<QueryOutcome, WatcherError> {
        let message = single_query(stream)?;
        let now = self.now()?;
        let answered = {
            let mut kevery = self.kevery();
            let processed = match kevery.process(&message, &now) {
                Ok(processed) => processed,
                Err(error @ KelError::Store { .. }) => return Err(WatcherError::kel(error)),
                Err(error) => return Ok(QueryOutcome::Refused(error)),
            };
            let said = message.event().said();
            let mut answers = kevery.take_answers();
            let answered = answers
                .iter()
                .position(|answered| answered.query().said() == said)
                .map(|position| answers.swap_remove(position));
            if answered.is_none() {
                debug!(?said, ?processed, "query not answered");
            }
            answered
        };
        let Some(answered) = answered else {
            return Ok(QueryOutcome::NotFound);
        };
        match answered.into_answer() {
            Answer::Replay { events, delegator, .. } => {
                let mut replay = Vec::new();
                for logged in events.iter().chain(&delegator) {
                    replay.extend(logged.replay().map_err(WatcherError::answer)?);
                }
                Ok(QueryOutcome::Answered(replay))
            }
            Answer::KeyState(state) => {
                let reply = ReplyRoute::KeyStateNotice {
                    source: self.identity.prefix().clone(),
                    state,
                }
                .to_reply(now)?;
                Ok(QueryOutcome::Answered(self.signed(&reply)?))
            }
            Answer::Mailbox { .. } => Ok(QueryOutcome::Mailbox),
            // An answer kind keri-kel adds later is not served until the watcher learns it.
            _ => Ok(QueryOutcome::NotFound),
        }
    }

    /// Answers an OOBI for `identifier`, naming `endpoint` when it names one, with replies the
    /// watcher signs now: a `/loc/scheme` reply for each URL it announces, and an `/end/role/add`
    /// reply naming itself its own `controller`, which keripy looks for to reach it. Returns `None`
    /// for an OOBI of any other identifier or endpoint, or when the watcher announces no URL.
    ///
    /// # Errors
    ///
    /// Returns [`WatcherError::Answer`] when a reply cannot be written, and
    /// [`WatcherError::Key`] when the watcher's key cannot sign.
    pub fn oobi(
        &self,
        identifier: &IdentifierPrefix,
        endpoint: Option<&IdentifierPrefix>,
    ) -> Result<Option<Vec<u8>>, WatcherError> {
        let own = self.identity.prefix();
        if identifier != own || endpoint.is_some_and(|endpoint| endpoint != own) || self.locations.is_empty() {
            return Ok(None);
        }
        let now = self.now()?;
        let mut stream = Vec::new();
        for (scheme, url) in &self.locations {
            let reply = ReplyRoute::LocationScheme(LocationScheme::new(own.clone(), *scheme, url.clone())?)
                .to_reply(now.clone())?;
            stream.extend(self.signed(&reply)?);
        }
        let role = ReplyRoute::EndRole {
            action: RouteAction::Add,
            end_role: EndRole::new(own.clone(), Role::Controller, own.clone()),
        }
        .to_reply(now)?;
        stream.extend(self.signed(&role)?);
        Ok(Some(stream))
    }

    /// Drops what has waited in the escrows longer than `timeout`, then retries the rest.
    ///
    /// # Errors
    ///
    /// Returns [`WatcherError::Kel`] when the store fails.
    pub fn sweep(&self, timeout: Duration) -> Result<Swept, WatcherError> {
        let at = (self.clock)();
        let now = timestamp(at)?;
        let cutoff = at.checked_sub(timeout).filter(|cutoff| *cutoff >= UNIX_EPOCH);
        let mut kevery = self.kevery();
        let expired = match cutoff {
            Some(cutoff) => kevery.expire_escrows(&timestamp(cutoff)?).map_err(WatcherError::kel)?,
            None => 0,
        };
        let unescrowed = kevery.process_escrows(&now).map_err(WatcherError::kel)?;
        drop_answers(&mut kevery);
        self.status.count(Counter::Expired, count(expired));
        Ok(Swept { expired, unescrowed })
    }

    /// Returns the OOBIs registrations queued for resolution.
    ///
    /// # Errors
    ///
    /// Returns [`WatcherError::Kel`] when the store fails.
    pub fn oobis(&self) -> Result<Vec<String>, WatcherError> {
        self.kevery().oobis().map_err(WatcherError::kel)
    }

    /// Returns the identifiers the watcher is asked to observe: those a registration added and no
    /// later one cut.
    ///
    /// # Errors
    ///
    /// Returns [`WatcherError::Kel`] when the store fails.
    pub fn observed(&self) -> Result<Vec<IdentifierPrefix>, WatcherError> {
        let observations = self
            .kevery()
            .observations(self.identity.prefix())
            .map_err(WatcherError::kel)?;
        let mut observed: Vec<IdentifierPrefix> = Vec::new();
        for (_, identifier, record) in observations {
            if record.enabled() && !observed.contains(&identifier) {
                observed.push(identifier);
            }
        }
        Ok(observed)
    }

    /// Returns what the watcher holds of `identifier`, or `None` when it holds no log for it.
    ///
    /// # Errors
    ///
    /// Returns [`WatcherError::Kel`] when the store fails.
    pub fn witnessed(&self, identifier: &IdentifierPrefix) -> Result<Option<Witnessed>, WatcherError> {
        let kevery = self.kevery();
        let Some(kever) = kevery.kever(identifier).map_err(WatcherError::kel)? else {
            return Ok(None);
        };
        let mut witnesses = Vec::new();
        for witness in kever.witnesses() {
            let mut url = None;
            for scheme in [Scheme::Https, Scheme::Http] {
                if let Some(location) = kevery.location(witness, scheme).map_err(WatcherError::kel)? {
                    url = Some(location.url().to_owned());
                    break;
                }
            }
            witnesses.push((witness.clone(), url));
        }
        Ok(Some(Witnessed {
            sequence_number: kever.sequence_number(),
            witnesses,
        }))
    }

    /// Offers a witness's answer to a key state request: a `/ksn/{witness}` reply about
    /// `identifier`, which keri-kel verifies and keeps as it keeps any notice.
    ///
    /// # Errors
    ///
    /// Returns [`WatcherError::Kel`] when keri-kel fails for a reason other than refusing it.
    pub fn accept_notice(
        &self,
        identifier: &IdentifierPrefix,
        witness: &IdentifierPrefix,
        answer: &[u8],
    ) -> Result<Notice, WatcherError> {
        let Ok(message) = Message::from_bytes(answer) else {
            return Ok(Notice::Unexpected);
        };
        let route =
            ReplyMessage::from_serialized(message.event().clone()).and_then(|reply| ReplyRoute::from_reply(&reply));
        let state = match route {
            Ok(ReplyRoute::KeyStateNotice { source, state })
                if &source == witness && state.identifier() == identifier =>
            {
                state
            }
            _ => return Ok(Notice::Unexpected),
        };
        let now = self.now()?;
        match self.kevery().process(&message, &now) {
            Ok(Processed::KeyStateAccepted) => Ok(Notice::Accepted(state)),
            Ok(processed) => {
                debug!(?processed, "key state notice not kept");
                Ok(Notice::Unexpected)
            }
            Err(KelError::KeyStateMismatch) => Ok(Notice::Contradicting(state)),
            Err(error @ KelError::Store { .. }) => Err(WatcherError::kel(error)),
            Err(error) => Ok(Notice::Refused(error)),
        }
    }

    /// Records that these sources report different events at `sequence_number` of `identifier`,
    /// returning how many of them were not recorded before.
    ///
    /// # Errors
    ///
    /// Returns [`WatcherError::Prefix`] or [`WatcherError::Said`] for one that cannot be written as
    /// qb64, and [`WatcherError::Store`] when the store fails.
    pub fn record_duplicity(
        &self,
        identifier: &IdentifierPrefix,
        sequence_number: u128,
        reported: &[(IdentifierPrefix, Said)],
    ) -> Result<usize, WatcherError> {
        let now = self.now()?;
        let sightings = reported
            .iter()
            .map(|(source, said)| {
                Ok(Sighting {
                    said: said.qb64().map_err(|source| WatcherError::Said { source })?,
                    source: qb64(source)?,
                    first_seen: now.clone(),
                })
            })
            .collect::<Result<Vec<_>, WatcherError>>()?;
        self.kevery()
            .store()
            .record_duplicity(&qb64(identifier)?, sequence_number, &sightings)
            .map_err(|source| WatcherError::Store { source })
    }

    /// Records that `witness` reports `state`, whose latest event is not the one the watcher holds:
    /// the watcher's own identifier stands for its log. Returns how many of the two were not
    /// recorded before.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Watcher::record_duplicity`], and [`WatcherError::Kel`] when the
    /// store fails.
    pub fn record_contradiction(
        &self,
        witness: &IdentifierPrefix,
        state: &KeyStateRecord,
    ) -> Result<usize, WatcherError> {
        let identifier = state.identifier();
        let sequence_number = state.sequence_number();
        let held = self
            .kevery()
            .logged(identifier, sequence_number)
            .map_err(WatcherError::kel)?
            .and_then(|logged| logged.event().said().map(Said::from_qb64))
            .transpose()
            .map_err(|source| WatcherError::Said { source })?;
        let mut reported = vec![(witness.clone(), state.said())];
        if let Some(held) = held {
            reported.insert(0, (self.identity.prefix().clone(), held));
        }
        self.record_duplicity(identifier, sequence_number, &reported)
    }

    /// Returns the duplicity recorded for `identifier`, by sequence number.
    ///
    /// # Errors
    ///
    /// Returns [`WatcherError::Prefix`] for an identifier that cannot be written as qb64, and
    /// [`WatcherError::Store`] when the store fails.
    pub fn duplicity(&self, identifier: &IdentifierPrefix) -> Result<Vec<(u128, Vec<Sighting>)>, WatcherError> {
        self.kevery()
            .store()
            .duplicity(&qb64(identifier)?)
            .map_err(|source| WatcherError::Store { source })
    }

    /// A reply signed by the watcher.
    fn signed(&self, reply: &ReplyMessage) -> Result<Vec<u8>, WatcherError> {
        Ok(SignedMessageBuilder::new(reply.serialized())
            .receipt_couples(vec![self.identity.sign(reply.raw())?])
            .build()?
            .into_bytes())
    }

    /// Returns what the watcher holds: the identifiers it observes, and what waits in its
    /// escrows.
    ///
    /// # Errors
    ///
    /// Returns [`WatcherError::Kel`] when the store fails.
    pub fn held(&self) -> Result<Held, WatcherError> {
        let observed = self.observed()?.len();
        let kevery = self.kevery();
        Ok(Held {
            observed,
            escrowed_events: kevery.escrowed_event_count().map_err(WatcherError::kel)?,
            waiting_receipts: kevery.waiting_receipt_count().map_err(WatcherError::kel)?,
            escrowed_queries: kevery.escrowed_query_count().map_err(WatcherError::kel)?,
        })
    }

    /// Returns the watcher's health: its identifier, what it holds, and how its witnesses have
    /// answered.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Watcher::held`], and [`WatcherError::Prefix`] when the identifier
    /// cannot be written as qb64.
    pub fn health(&self) -> Result<Health, WatcherError> {
        Ok(self.status.health(qb64(self.identity.prefix())?, self.held()?))
    }

    /// Returns the watcher's counters, what it holds and its witnesses' health, as Prometheus
    /// text.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Watcher::held`].
    pub fn metrics(&self) -> Result<String, WatcherError> {
        Ok(self.status.metrics(self.held()?))
    }

    pub(crate) const fn status(&self) -> &Status {
        &self.status
    }

    fn now(&self) -> Result<Timestamp, WatcherError> {
        timestamp((self.clock)())
    }

    fn kevery(&self) -> MutexGuard<'_, Kevery<RedbStore>> {
        // Kevery's state is in its store, written a transaction at a time, so a panic while it was
        // held leaves nothing half-done.
        self.kevery.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Runs blocking work, keri-kel's and redb's, on tokio's blocking pool.
pub(crate) async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, WatcherError> + Send + 'static,
) -> Result<T, WatcherError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|_| WatcherError::Interrupted)?
}

/// A count as a counter's increment.
pub(crate) fn count(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}

fn qb64(identifier: &IdentifierPrefix) -> Result<String, WatcherError> {
    identifier.qb64().map_err(|source| WatcherError::Prefix { source })
}

/// `at` as keripy writes it, in UTC with microseconds; the epoch for a time before it.
fn timestamp(at: SystemTime) -> Result<Timestamp, WatcherError> {
    let since = at.duration_since(UNIX_EPOCH).unwrap_or_default();
    let (year, month, day) = civil(since.as_secs() / 86_400);
    let of_day = since.as_secs() % 86_400;
    let text = format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:06}+00:00",
        of_day / 3600,
        of_day % 3600 / 60,
        of_day % 60,
        since.subsec_micros()
    );
    Timestamp::parse(&text).map_err(|source| WatcherError::Clock { source })
}

/// The year, month and day of the day `days` after the epoch.
const fn civil(days: u64) -> (u64, u64, u64) {
    let shifted = days + 719_468;
    let era = shifted / 146_097;
    let day_of_era = shifted % 146_097;
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + if month <= 2 { 1 } else { 0 };
    (year, month, day)
}

fn single_query(stream: &[u8]) -> Result<Message, WatcherError> {
    let mut messages = parse_stream(stream)
        .map_err(|source| WatcherError::Stream { source })?
        .into_iter();
    let (Some(message), None) = (messages.next(), messages.next()) else {
        return Err(WatcherError::NotAQuery);
    };
    if message.event().event_kind().ok().flatten() != Some(EventKind::Query) {
        return Err(WatcherError::NotAQuery);
    }
    Ok(message)
}

fn drop_answers(kevery: &mut Kevery<RedbStore>) {
    for answered in kevery.take_answers() {
        info!(
            query = answered.query().said(),
            requester = ?answered.requester(),
            "answer to an escrowed query dropped"
        );
    }
}

impl std::fmt::Debug for Watcher {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Watcher")
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_time_is_written_as_keripy_writes_it() -> Result<(), WatcherError> {
        for (seconds, micros, text) in [
            (0, 0, "1970-01-01T00:00:00.000000+00:00"),
            (951_782_399, 999_999, "2000-02-28T23:59:59.999999+00:00"),
            (951_782_400, 0, "2000-02-29T00:00:00.000000+00:00"),
            (1_609_459_200, 1, "2021-01-01T00:00:00.000001+00:00"),
            (1_709_251_199, 0, "2024-02-29T23:59:59.000000+00:00"),
            (4_102_444_800, 0, "2100-01-01T00:00:00.000000+00:00"),
        ] {
            let at = UNIX_EPOCH + Duration::new(seconds, micros * 1000);
            assert_eq!(timestamp(at)?.as_str(), text);
        }
        assert_eq!(
            timestamp(UNIX_EPOCH - Duration::from_secs(1))?.as_str(),
            "1970-01-01T00:00:00.000000+00:00"
        );
        Ok(())
    }
}
