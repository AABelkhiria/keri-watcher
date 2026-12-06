//! A store keeps its tables in a database it shares, beside the other tables there.

use std::error::Error;
use std::sync::Arc;

use keri_kel::ReplyStore;
use keri_store_redb::RedbStore;
use keri_store_redb::redb::backends::InMemoryBackend;
use keri_store_redb::redb::{Database, ReadableDatabase, TableDefinition};

const OTHER: TableDefinition<&str, &[u8]> = TableDefinition::new("other");

#[test]
fn a_shared_database_keeps_the_store_and_its_neighbour() -> Result<(), Box<dyn Error>> {
    let database = Arc::new(Database::builder().create_with_backend(InMemoryBackend::new())?);
    let mut store = RedbStore::with_database(Arc::clone(&database))?;

    let transaction = database.begin_write()?;
    transaction.open_table(OTHER)?.insert("key", b"value".as_slice())?;
    transaction.commit()?;
    store.hold_oobi("http://127.0.0.1:5642/oobi")?;

    assert_eq!(store.oobis()?, ["http://127.0.0.1:5642/oobi"]);
    // A second store on the same database reads what the first wrote.
    assert_eq!(
        RedbStore::with_database(Arc::clone(&database))?.oobis()?,
        store.oobis()?
    );
    let read = database.begin_read()?;
    assert_eq!(
        read.open_table(OTHER)?.get("key")?.map(|value| value.value().to_vec()),
        Some(b"value".to_vec())
    );
    Ok(())
}
