use std::fs;
use std::os::unix::fs::PermissionsExt as _;

use honk_config::parser::{SourceLimits, parse_dae_sources};

use super::*;

const MAIN: &str = "global { log_level: info }\nexperimental { native_api { enabled: true } }\n";

struct Fixture {
    _directory: tempfile::TempDir,
    data_dir: PathBuf,
    entry: PathBuf,
}

fn fixture() -> Fixture {
    let directory = tempfile::tempdir().unwrap();
    let data_dir = directory.path().join("data");
    fs::create_dir(&data_dir).unwrap();
    Fixture {
        entry: directory.path().join("etc/config.dae"),
        data_dir,
        _directory: directory,
    }
}

fn db_path(fixture: &Fixture) -> PathBuf {
    fixture
        .data_dir
        .join(crate::state::STATE_DIR)
        .join(crate::state::DB_FILE)
}

fn sources(entry: &Path, content: &str) -> Vec<SourceSnapshot> {
    parse_dae_sources(
        &[(entry.to_path_buf(), Arc::from(content))],
        SourceLimits::default(),
        &mut Vec::new(),
    )
    .unwrap()
    .sources
}

fn initialized(fixture: &Fixture) -> DbStore {
    let store = DbStore::open_in(&fixture.data_dir, &fixture.entry).unwrap();
    let main = sources(&fixture.entry, MAIN);
    let secrets = StoredSecrets {
        native_api: "native-token".into(),
        clash_api: String::new(),
    };
    let number = store
        .initialize(&main, &ListenerSecrets::empty(), &secrets, "startup")
        .unwrap();
    assert_eq!(number, 1);
    store
}

fn write(store: &DbStore, content: &str) -> Pending {
    let pin = store.pin(store.entry()).unwrap();
    let candidate = sources(store.entry(), content);
    store
        .commit(pin, content, &candidate, "control", Box::new(|| Ok(())))
        .unwrap()
}

#[test]
fn cache_writes_stop_at_the_budget_so_a_large_revision_still_commits() {
    use crate::state::cache::{CacheDb, MAX_DNS_ROWS};

    let directory = tempfile::tempdir().unwrap();
    // 32 MiB ceiling: an 8 MiB budget for cache writes and 24 MiB for strict ones.
    let state = Arc::new(StateDb::open_for_test(directory.path(), 8192));
    let db = CacheDb::open(Arc::clone(&state)).unwrap();
    // Rows with a 64-hex key and an entry near 4 KiB spill to an overflow
    // page: 4096 of them take about 18 MiB.
    for batch in 0..8u64 {
        let rows = (0..512u64)
            .map(|index| {
                (
                    format!("{batch:032x}{index:032x}"),
                    10_000 + index,
                    vec![7; 4050],
                )
            })
            .collect();
        db.write_dns(rows).unwrap();
    }

    let entry = directory.path().join("etc/config.dae");
    let store = DbStore::open(Arc::clone(&state), &entry).unwrap();
    let initial = parse_dae_sources(
        &[(entry.clone(), Arc::from("global {}\n"))],
        SourceLimits::default(),
        &mut Vec::new(),
    )
    .unwrap()
    .sources;
    let none = crate::native_api::secrets::ListenerSecrets::new(&[], "");
    store
        .initialize(&initial, &none, &Default::default(), "startup")
        .unwrap();
    // Just under 16 MiB of stored JSON once every quote is escaped.
    let content = format!("global {{}}\n# {}\n", "\"".repeat(8_380_000));
    let candidate = parse_dae_sources(
        &[(entry.clone(), Arc::from(content.as_str()))],
        SourceLimits::default(),
        &mut Vec::new(),
    )
    .unwrap()
    .sources;
    let pin = store.pin(&entry).unwrap();
    let pending = store
        .commit(pin, &content, &candidate, "control", Box::new(|| Ok(())))
        .unwrap();
    assert_eq!(store.promote(pending), Ok(2));
    let rows: i64 = state
        .strict()
        .query_row("SELECT count(*) FROM dns_answer", [], |row| row.get(0))
        .unwrap();
    assert!(rows < MAX_DNS_ROWS, "the budget prunes DNS rows: {rows}");
}

#[test]
fn an_open_db_keeps_the_entry_of_its_active_revision() {
    let fixture = fixture();
    let store = DbStore::open_in(&fixture.data_dir, &fixture.entry).unwrap();
    assert!(db_path(&fixture).is_file());
    assert_eq!(store.head().unwrap(), None);
    assert!(read_active(&fixture.data_dir).unwrap().is_none());
    drop(store);

    let reopened = initialized(&fixture);
    drop(reopened);
    let store = DbStore::open_in(&fixture.data_dir, Path::new("/elsewhere/other.dae")).unwrap();
    assert_eq!(store.entry(), fixture.entry);
    let loaded = store.load(&HashMap::new(), &mut Vec::new()).unwrap();
    assert_eq!(loaded.config.experimental.native_api.secret, "native-token");
    assert_eq!(loaded.config.global.log_level, "info");
}

#[test]
fn source_labels_resolve_lexically_inside_the_root() {
    let fixture = fixture();
    let store = DbStore::open_in(&fixture.data_dir, &fixture.entry).unwrap();
    let root = fixture.entry.parent().unwrap();
    assert_eq!(
        store.resolve("conf.d/a.dae").unwrap(),
        root.join("conf.d/a.dae")
    );
    assert_eq!(
        store.resolve(root.join("b.dae").to_str().unwrap()).unwrap(),
        root.join("b.dae")
    );
    assert_eq!(
        store.resolve("conf.d/./a.dae").unwrap(),
        root.join("conf.d/a.dae")
    );
    for label in [
        "../escape.dae",
        "/other/c.dae",
        "conf.d/../a.dae",
        "notes.txt",
        "",
    ] {
        assert!(store.resolve(label).is_err(), "{label}");
    }
}

#[test]
fn promote_on_a_moved_head_conflicts() {
    let fixture = fixture();
    let store = initialized(&fixture);
    let first = write(&store, "global { log_level: debug }\n");
    let second = write(&store, "global { log_level: warn }\n");
    assert_eq!(store.promote(first), Ok(2));
    assert_eq!(store.promote(second), Err(WriteError::Conflict));
    assert_eq!(store.head().unwrap(), Some(2));

    let fixture = self::fixture();
    let store = initialized(&fixture);
    let pin = store.pin(store.entry()).unwrap();
    assert_eq!(store.promote(write(&store, "global {}\n")), Ok(2));
    let content = "global { log_level: error }\n";
    let candidate = sources(store.entry(), content);
    assert_eq!(
        store
            .commit(pin, content, &candidate, "control", Box::new(|| Ok(())))
            .err(),
        Some(WriteError::Conflict)
    );
}

#[test]
fn candidates_with_listener_secrets_are_not_recorded() {
    let fixture = fixture();
    let store = initialized(&fixture);
    let refused = |content: &str| {
        let pin = store.pin(store.entry()).unwrap();
        let candidate = sources(store.entry(), content);
        store
            .commit(pin, content, &candidate, "control", Box::new(|| Ok(())))
            .err()
    };
    assert_eq!(
        refused("experimental { native_api { secret: 'leaked' } }\n"),
        Some(WriteError::SecretSource)
    );
    assert_eq!(refused("# native-token\n"), Some(WriteError::SecretContent));
}

#[test]
fn pruning_restoration_source_keeps_the_previous_head_as_parent() {
    let fixture = fixture();
    let store = initialized(&fixture);
    for _ in 1..MAX_REVISIONS {
        store
            .promote(write(&store, "routing { fallback: direct }"))
            .unwrap();
    }
    let selected = store.load_revision(1, &mut vec![]).unwrap().unwrap();
    let restore = store
        .stage(&selected.sources, "control", Origin::Activate(1))
        .unwrap();
    let number = store.promote(restore).unwrap();
    let (row, _) = store.revision_detail(number).unwrap().unwrap();
    assert!(!store.revision_exists(1).unwrap());
    assert_eq!(row.origin, "activate");
    assert_eq!(row.parent, Some(number - 1));
    assert_eq!(row.restored_from, None);
}

#[test]
fn retention_keeps_fifty_revisions_and_the_active_one() {
    let fixture = fixture();
    let store = initialized(&fixture);
    for index in 0..55 {
        let number = store
            .promote(write(
                &store,
                &format!("global {{ tproxy_port: {} }}\n", 20000 + index),
            ))
            .unwrap();
        assert_eq!(number, index + 2);
    }
    let connection = store.state.strict();
    let (count, oldest): (i64, i64) = connection
        .query_row("SELECT count(*), min(number) FROM revision", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .unwrap();
    assert_eq!((count, oldest), (MAX_REVISIONS as i64, 7));
    let parent: Option<i64> = connection
        .query_row("SELECT parent FROM revision WHERE number = 7", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(parent, None);
    assert_eq!(head(&connection).unwrap(), Some(56));
    drop(connection);
    let loaded = store.load(&HashMap::new(), &mut Vec::new()).unwrap();
    assert_eq!(loaded.config.global.tproxy_port, 20054);
}

#[test]
fn raw_export_survives_rejected_active_config() {
    use honk_config::parser::source_edit::strip_listener_secrets;

    let fixture = fixture();
    let store = initialized(&fixture);
    let main = "include { a.dae }\n# entry first\n";
    let child = "datapath {\n host { xsk_mode: copy }\n}\nexperimental {\n native_api {\n }\n}\n";
    let files =
        [("config.dae", None, main), ("a.dae", Some(0), child)].map(|(name, parent, content)| {
            StoredSource {
                name: name.into(),
                parent,
                content: content.into(),
                sha256: digest(content.as_bytes()),
            }
        });
    let connection = store.state.strict();
    let number = insert(
        &connection,
        Some(1),
        &store.root,
        &files,
        "test",
        Origin::Write,
    )
    .unwrap();
    connection
        .execute("UPDATE head SET active = ?1", [number])
        .unwrap();
    drop(connection);

    let expected = format!("# entry first\n{child}");
    assert_eq!(
        export(&fixture.data_dir, false).unwrap(),
        format!("# listener secrets omitted\n{expected}")
    );
    let restored = export(&fixture.data_dir, true).unwrap();
    assert!(restored.contains("native-token"));
    assert_eq!(strip_listener_secrets(&restored).unwrap(), expected);
    let StoreError::InvalidConfig(error) = read_active(&fixture.data_dir).unwrap_err() else {
        panic!("expected a configuration diagnostic")
    };
    assert_eq!(error.diagnostic.code, "removed-host-xsk-mode");
    assert_eq!(
        error.diagnostic.setting.to_string(),
        "datapath.host.xsk_mode"
    );

    store
        .state
        .strict()
        .execute(
            "UPDATE revision SET content_sha256 = '' WHERE number = ?1",
            [number],
        )
        .unwrap();
    assert!(matches!(
        read_active(&fixture.data_dir),
        Err(StoreError::Corrupt)
    ));
    assert!(matches!(
        export(&fixture.data_dir, false),
        Err(StoreError::Corrupt)
    ));
}

#[test]
fn verified_revision_cannot_exceed_the_source_byte_budget() {
    for size in [MAX_SOURCE_BYTES, MAX_SOURCE_BYTES + 1] {
        let content = "x".repeat(size);
        let encoded = serde_json::to_string(&[StoredSource {
            name: "config.dae".into(),
            parent: None,
            sha256: digest(content.as_bytes()),
            content,
        }])
        .unwrap();
        let result = checked_sources(&encoded, &digest(encoded.as_bytes()), size as i64);
        if size == MAX_SOURCE_BYTES {
            assert_eq!(result.unwrap()[0].content.len(), size);
        } else {
            assert!(matches!(result, Err(StoreError::Corrupt)));
        }
    }
}

#[test]
fn cli_export_restores_secrets_into_a_new_private_file() {
    let fixture = fixture();
    let store = initialized(&fixture);
    let out = fixture.data_dir.join("export.dae");
    export_to(&fixture.data_dir, &out, true).unwrap();
    assert_eq!(
        fs::symlink_metadata(&out).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let text = fs::read_to_string(&out).unwrap();
    let exported = honk_config::parser::parse_dae_config(&text).unwrap();
    exported.validate().unwrap();
    assert_eq!(exported.experimental.native_api.secret, "native-token");
    assert_eq!(
        exported,
        store.load(&HashMap::new(), &mut Vec::new()).unwrap().config
    );

    let bare = fixture.data_dir.join("bare.dae");
    export_to(&fixture.data_dir, &bare, false).unwrap();
    let text = fs::read_to_string(&bare).unwrap();
    assert!(text.starts_with("# listener secrets omitted\n"));
    assert!(!text.contains("native-token"));

    fs::write(&out, "kept").unwrap();
    assert!(export_to(&fixture.data_dir, &out, true).is_err());
    assert_eq!(fs::read_to_string(&out).unwrap(), "kept");
    assert!(fs::read_dir(&fixture.data_dir).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".tmp")
    }));
    assert_eq!(store.head().unwrap(), Some(1));
}

#[test]
fn export_syncs_the_current_directory_for_a_bare_filename() {
    assert_eq!(publication_dir(Path::new("exported.dae")), Path::new("."));
    assert_eq!(
        publication_dir(Path::new("out/exported.dae")),
        Path::new("out")
    );
    assert_eq!(
        publication_dir(Path::new("/tmp/exported.dae")),
        Path::new("/tmp")
    );
}

#[test]
fn head_cache_and_existence_follow_promote() {
    let fixture = fixture();
    let store = initialized(&fixture);
    assert_eq!(store.cached_head(), Some((1, None)));
    let pending = write(&store, "global { log_level: debug }\n");
    assert_eq!(store.promote(pending), Ok(2));
    assert_eq!(store.cached_head(), Some((2, Some(1))));
    assert!(store.revision_exists(1).unwrap());
    assert!(!store.revision_exists(9).unwrap());
}

#[test]
fn retention_counts_the_stored_json() {
    let fixture = fixture();
    let store = initialized(&fixture);
    // 4.5 MiB of source, 9 MiB once JSON escapes every quote.
    let quoted = format!("global {{}}\n# {}\n", "\"".repeat(4608 * 1024));
    assert_eq!(store.promote(write(&store, &quoted)), Ok(2));
    for (number, lose_reply) in [(3, false), (4, true)] {
        let again = format!("{quoted}# revision {number}\n");
        store.lose_commit_reply.store(lose_reply, Ordering::Release);
        assert_eq!(store.promote(write(&store, &again)), Ok(number));
        assert!(!store.blocked());
        assert_eq!(store.cached_head(), Some((number, None)));
        let (active, revisions) = store.revisions().unwrap();
        assert_eq!(active, Some(number));
        assert_eq!(
            revisions
                .iter()
                .map(|row| (row.number, row.parent))
                .collect::<Vec<_>>(),
            [(number, None)]
        );
    }

    // 3 MiB of control characters stores as 18 MiB of `\u0001` escapes.
    let content = format!("global {{}}\n# {}\n", "\u{1}".repeat(3 * 1024 * 1024));
    let pin = store.pin(store.entry()).unwrap();
    let candidate = sources(store.entry(), &content);
    assert_eq!(
        store
            .commit(pin, &content, &candidate, "control", Box::new(|| Ok(())))
            .err(),
        Some(WriteError::TooLarge)
    );
}

#[test]
fn export_reads_the_db_with_and_without_a_daemon_connection() {
    let fixture = fixture();
    let store = initialized(&fixture);
    assert_eq!(store.promote(write(&store, MAIN)), Ok(2));
    let open = export(&fixture.data_dir, false).unwrap();
    drop(store);
    assert_eq!(export(&fixture.data_dir, false).unwrap(), open);
    assert!(open.contains("log_level: info"));
}

/// A copy of `fixture`'s db as a crash leaves it in the middle of a
/// transaction under a rollback journal: pages written, journal hot.
fn hot_journal_copy(fixture: &Fixture) -> tempfile::TempDir {
    let path = db_path(fixture);
    Connection::open(&path)
        .unwrap()
        .execute_batch("PRAGMA journal_mode = DELETE")
        .unwrap();
    let writer = Connection::open(&path).unwrap();
    writer
        .execute_batch(
            "PRAGMA cache_size = 10;
             BEGIN IMMEDIATE;
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 5000)
             INSERT INTO legacy_import (source, done_at) SELECT 'row' || i, i FROM n;",
        )
        .unwrap();
    let copy = tempfile::tempdir().unwrap();
    let state = copy.path().join(crate::state::STATE_DIR);
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    for name in [crate::state::DB_FILE, "honk.db-journal"] {
        let source = path.with_file_name(name);
        fs::copy(&source, state.join(name)).unwrap();
        fs::set_permissions(state.join(name), fs::Permissions::from_mode(0o600)).unwrap();
    }
    drop(writer);
    assert!(fs::metadata(state.join("honk.db-journal")).unwrap().len() > 0);
    copy
}

#[test]
fn a_hot_rollback_journal_is_rolled_back_by_open_and_by_export() {
    let fixture = fixture();
    drop(initialized(&fixture));
    let exported = hot_journal_copy(&fixture);
    let text = export(exported.path(), false).unwrap();
    assert!(text.contains("log_level: info"));

    let opened = hot_journal_copy(&fixture);
    let state = StateDb::open(opened.path()).unwrap();
    let rows: i64 = state
        .strict()
        .query_row("SELECT count(*) FROM legacy_import", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 0, "the interrupted transaction is rolled back");
}

#[test]
fn export_closing_last_leaves_the_wal_in_place() {
    let fixture = fixture();
    let store = initialized(&fixture);
    assert_eq!(store.promote(write(&store, MAIN)), Ok(2));
    // A copy taken while the store is open is what a crashed daemon leaves.
    let copy = tempfile::tempdir().unwrap();
    let state = copy.path().join(crate::state::STATE_DIR);
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    for name in [crate::state::DB_FILE, "honk.db-wal"] {
        fs::copy(db_path(&fixture).with_file_name(name), state.join(name)).unwrap();
        fs::set_permissions(state.join(name), fs::Permissions::from_mode(0o600)).unwrap();
    }
    drop(store);
    let wal = fs::read(state.join("honk.db-wal")).unwrap();
    assert!(!wal.is_empty());
    assert!(
        export(copy.path(), false)
            .unwrap()
            .contains("log_level: info")
    );
    assert_eq!(fs::read(state.join("honk.db-wal")).unwrap(), wal);
}

#[test]
fn export_reads_each_previous_schema_without_migrating_it() {
    for (directory, _, _, content) in crate::state::tests::previous_databases() {
        assert!(
            export(directory.path(), false)
                .unwrap()
                .contains(content.trim())
        );
    }
}

#[test]
fn named_revisions_and_restored_older_active_survive_pruning() {
    let fixture = fixture();
    let store = initialized(&fixture);
    // Name revision #1, then commit 55 unnamed revisions exceeding MAX_REVISIONS.
    store.rename_revision(1, Some("baseline")).unwrap();
    for i in 2..=56 {
        let body = format!("global {{ tproxy_port: {} }}\n", 21000 + i);
        assert_eq!(store.promote(write(&store, &body)), Ok(i));
    }
    let (_, revisions) = store.revisions().unwrap();
    let numbers: Vec<i64> = revisions.iter().map(|r| r.number).collect();
    assert!(
        numbers.contains(&1),
        "named rev #1 must survive 55 unnamed commits: {numbers:?}"
    );
    // Pick an older surviving unnamed revision, add 4 large named revisions (~12+ MiB)
    // to approach MAX_RETAINED_BYTES, restore `older` as active, and prune.
    let older = numbers
        .iter()
        .copied()
        .find(|&n| n != 1 && n != 56)
        .expect("older unnamed revision");
    let chunk = format!("global {{}}\n# {}\n", "a".repeat(3 * 1024 * 1024));
    for k in 0..4 {
        let text = format!("{chunk}# named-{k}\n");
        let n = store.promote(write(&store, &text)).unwrap();
        store
            .rename_revision(n, Some(&format!("snap-{k}")))
            .unwrap();
    }
    // Restore `older` as active head and prune; BOTH `older` (pre-accounted before Pass 1)
    // AND small named rev #1 must survive.
    {
        let conn = store.state.strict();
        conn.execute("UPDATE head SET active = ?1 WHERE id = 1", [older])
            .unwrap();
        prune(&conn, older).unwrap();
    }
    let (active, after) = store.revisions().unwrap();
    assert_eq!(active, Some(older));
    let after_nums: Vec<i64> = after.iter().map(|r| r.number).collect();
    assert!(
        after_nums.contains(&older),
        "restored older active must be pre-accounted before Pass 1: {after_nums:?}"
    );
    assert!(
        after_nums.contains(&1),
        "small named rev #1 must survive alongside active: {after_nums:?}"
    );
}

#[test]
fn list_fifty_large_revisions_stays_under_256kib_and_detects_tamper() {
    const CHILD: &str = "HONK_DB_LIST_ALLOC_ISOLATED";
    const NAME: &str = "native_api::store::db::tests::list_fifty_large_revisions_stays_under_256kib_and_detects_tamper";
    if crate::test_support::run_exact_in_child(CHILD, NAME) {
        return;
    }

    let fixture = fixture();
    let store = initialized(&fixture);
    // 50 revisions x ~200 KiB each (~10 MiB JSON with `\n` escapes).
    let line = format!("# {}\n", "z".repeat(120));
    let pad = line.repeat(1650);
    for i in 2..=50 {
        let text = format!("global {{ tproxy_port: {} }}\n{pad}", 22000 + i);
        assert_eq!(store.promote(write(&store, &text)), Ok(i));
    }
    // Warm prepared statement cache once before measuring steady-state list heap.
    let (active, warm) = store.revision_rows(false).unwrap();
    assert_eq!(active, Some(50));
    assert_eq!(warm.len(), 50);

    let region = stats_alloc::Region::new(&stats_alloc::INSTRUMENTED_SYSTEM);
    let (active, listed) = store.revision_rows(false).unwrap();
    let stats = region.change();
    assert_eq!(active, Some(50));
    assert_eq!(listed.len(), 50);
    assert!(
        stats.bytes_allocated < 256 * 1024,
        "listing 50 x 200 KiB revisions allocated {} bytes (limit 256 KiB); content must not be copied to Rust heap",
        stats.bytes_allocated
    );
    drop(listed);

    // Mutate 1 byte of stored `sources` JSON in SQLite; strict list must report Corrupt.
    {
        let conn = store.state.strict();
        let raw: String = conn
            .query_row("SELECT sources FROM revision WHERE number = 50", [], |r| {
                r.get(0)
            })
            .unwrap();
        let mut tampered = raw.into_bytes();
        let pos = tampered.iter().position(|&b| b == b'z').unwrap();
        tampered[pos] = b'y';
        conn.execute(
            "UPDATE revision SET sources = ?1 WHERE number = 50",
            [String::from_utf8(tampered).unwrap()],
        )
        .unwrap();
    }
    assert!(matches!(
        store.revision_rows(false),
        Err(StoreError::Corrupt)
    ));
    // Recovery tolerant mode still returns metadata without failing.
    let (_, recovered) = store.revision_rows(true).unwrap();
    assert_eq!(recovered.len(), 50);
    assert!(recovered[0].sources.is_empty());
}
