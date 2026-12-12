# Changelog

> Following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
> and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.3]

### Changed

- `keri-store-redb` moved to the [keri-kel](https://github.com/AABelkhiria/keri-kel) repository and
  is no longer released from this workspace.
- The crates build against `keri-cesr` 0.1.1, `keri-kel` 0.2.1, `keri-protocol` 0.2.4 and
  `keri-store-redb` 0.2.1.

## [0.1.2] - 2026-12-08

### Added

- `keri-store-redb`: `RedbStore::with_database` keeps the store's tables in a database shared with
  other tables, and the crate re-exports `redb`.

### Changed

- The crates build against `keri-kel` 0.1.4 and `keri-protocol` 0.2.3.

## [0.1.1] - 2026-12-04

### Changed

- `Ingested` counts the messages left in escrow, and `Ingested::took_any` tells whether a stream
  brought anything the watcher holds.
- `Clock` and `system_clock` give a `std::time::SystemTime`; `chrono` is no longer a dependency.
- `curve25519-dalek` updated to 5.1.

### Fixed

- An OOBI was reported resolved when every message it served was refused or left in escrow. It now
  fails unless at least one message was accepted or already held.

## [0.1.0] - 2026-10-30

First release of the watcher: a standalone service that keeps an independent, verified copy of KERI
key event logs and reports when an identifier's witnesses disagree.

### Added

- **Identifier observation**: controllers register identifiers through `/watcher` replies; the
  watcher polls each identifier's witnesses and fetches the events its log lacks.
- **Duplicity detection**: conflicting witness reports are recorded by sequence number and source,
  and served at `GET /duplicity/{aid}`.
- **Verified storage**: every message goes through `keri-kel` before it is kept; what cannot be
  decided yet waits in escrow, retried and expired by a background sweeper.
- **Message ingest**: `POST /` and `PUT /` take CESR streams as keripy sends them.
- **Queries**: `POST /query` answers `logs` and `ksn` queries, the latter with a reply signed by the
  watcher; `mbx` is not supported and returns `501`.
- **OOBI support**: serves the watcher's own OOBI at `GET /oobi/{aid}`, and resolves the OOBIs
  registrations give.
- **keripy interoperability**: works with keripy-based controllers and witnesses.
- **Persistence**: logs, registrations and escrows are kept in one redb database, and the watcher's
  non-transferable identifier is derived from one salt file, so both survive restarts.
- **Operations**: one TOML configuration file, `GET /health`, and Prometheus metrics at
  `GET /metrics`.
- **Library crates**: `keri-watch` for the watcher's decision logic, and `keri-store-redb` for a
  persistent `keri-kel` store.
