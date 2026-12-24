//! crypto-probe <key file> encrypt <fields json> <payload json>
//!   generates a data key per subject with skilj's KeyFileProvider, protects
//!   the payload with skilj's try_protect_sensitive_fields and prints one
//!   JSON object: {"payload": .., "keys": {"<subject_key>/<subject_value>":
//!   {"version": n, "wrapped": "<hex>"}}}
//! crypto-probe <key file> decrypt <fields json> <protected payload json> <keys json>
//!   unwraps the keys (as encrypt prints them) and prints the payload
//!   revealed with skilj's reveal_sensitive_fields.
//! crypto-probe <key file> db-encrypt <database url> <context> <subject key> <subject value> <plaintext>
//!   gets (or provisions) the subject's data key with skilj's
//!   get_or_create_encryption_key and prints the plaintext encrypted under it.
//! crypto-probe <key file> db-decrypt <database url> <context> <subject key> <subject value> <ciphertext>
//!   the same, printing the ciphertext decrypted.
//! crypto-probe <key file> db-rotate <database url>
//!   rotates the default key with skilj's rotate_master_key and prints the new version.
//! crypto-probe <key file> db-assign <database url> <context> <key>
//!   assigns the bounded context its own key (created) with assign_encryption_key.
//! crypto-probe <key file> db-rewrap <database url> <context>
//!   rewraps the context's data keys towards the key it uses with rewrap_data_keys_once,
//!   at that key's recorded version; prints "<rewrapped> <unreadable>", or "held" when
//!   another instance holds the rewrap's lock.
//! crypto-probe <key file> db-retire <database url> <key|->
//!   retire_master_key_versions below the recorded version of the key (- for the
//!   default key); prints whether it retired.
//! crypto-probe blind <root keys, hex, oldest first, comma-separated> <context> <tag key> <email|compact> <generation> <value>...
//!   prints, per value, one line: the blind tag skilj-core's BlindIndex derives at
//!   the generation, then a last line with the constraint's key fingerprint at it.
//! crypto-probe db-blind-register <database url> <root keys> <context> <tag key> <email|compact>
//!   records the blind tag as skilj's startup does (register_blind_tag, at the
//!   current generation, erased with subject customer/customer).
//! crypto-probe db-blind-rotate <database url> <root keys> <context> <tag key> <email|compact> <from>
//!   rewraps the stored tags from generation <from> to the next with rotate_blind_tag.
//! crypto-probe db-blind-forget <database url> <context> <subject key> <subject value>
//!   forget_subject_in_blind_tags; prints how many events lost a tag.
//! crypto-probe <key file> db-blob-upload <database url> <context> <subject key|-> <subject value|-> <file>
//!   uploads the file's bytes as a blob with skilj's upload_blob (PostgresBlobStore, or S3BlobStore),
//!   encrypted for the subject unless it is "-", and prints the reference JSON.
//! crypto-probe <key file> db-blob-read <database url> <context> <id>
//!   reads the blob with skilj's read_blob and prints its bytes in hex, or
//!   "none" when there is no live blob, or "error: .." when its stream fails.
//! crypto-probe <key file> db-secret-put <database url> <context> <name> <value> [<expires at, epoch microseconds>]
//!   stores the next version of the secret with skilj's put_secret_value and prints its version.
//! crypto-probe <key file> db-secret-fetch <database url> <context> <name> <role id>
//!   prints the secret's value fetched by the role with fetch_secret_value, or "error: <code>".
//! crypto-probe <key file> db-secret-revoke <database url> <context> <name>
//!   revoke_secret; prints the revoked version, or "error: <code>".
//! crypto-probe <key file> db-secret-grant <database url> <context> <name> <role id>
//!   grant_secret_access; prints the grant's id.
//! crypto-probe <key file> db-secret-list <database url> <context>
//!   list_active_secrets, as a JSON array of {"name", "version", "status", "expires_at",
//!   "last_read_at", "last_read_by"}, the times in epoch microseconds.
//! crypto-probe legacy-wrap <legacy master key, hex> <plaintext>
//!   generates a data key wrapped as skilj did before key providers
//!   (try_generate_and_wrap_data_key) and prints {"wrapped": "<hex>", "nonce":
//!   "<hex>", "ciphertext": <the plaintext encrypted under it>}.
//! With SKILJ_PROBE_S3_BUCKET set, the db-blob- modes keep the bytes in that bucket with
//! skilj-blob-s3's S3BlobStore::from_env (the AWS_* variables), under SKILJ_PROBE_S3_PREFIX.
//! With SKILJ_PROBE_VAULT_KEY set, the key file modes use skilj-core's
//! VaultTransitProvider on that Transit key instead (VaultTransitProvider::from_env:
//! VAULT_ADDR and VAULT_TOKEN), and ignore the key file.
//! With SKILJ_PROBE_LEGACY_KEY (hex) set, the key file modes' key service also
//! reads data keys from before key providers (with_legacy_master_key).
//! crypto-probe reserved-schemas
//!   prints the JSON Schema texts skilj registers its reserved event types under
//!   ({"EventRetracted": "<schema text>", ..}), which resources/skilj/reserved_event_types.json holds.
use skilj_core::encryption::{KeyFileProvider, KeyService, StoredWrap};
use skilj_core::event_store::{BoundedContext, BoundedContextStatus, EncryptionKey, EncryptionKeyStatus};
use skilj_core::shared::SensitiveField;
use std::collections::HashMap;

fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }
fn unhex(s: &str) -> Vec<u8> { (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect() }

fn fields(json: &str) -> Vec<SensitiveField> { serde_json::from_str(json).unwrap() }

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args[1].starts_with("db-blind-") {
        use skilj_core::blind::{normalize, BlindIndex, BlindIndexKey, BlindTagDeclaration, Erasure, Normalizer};
        let pool = skilj_core::db::connect(&args[2]).await.unwrap();
        if args[1] == "db-blind-forget" {
            let n = skilj_core::db::forget_subject_in_blind_tags(&pool, &args[3], &args[4], &args[5]).await.unwrap();
            println!("{n}");
            return;
        }
        let mut roots: Vec<BlindIndexKey> = args[3]
            .split(',')
            .map(|h| BlindIndexKey::from_bytes(unhex(h).try_into().unwrap()))
            .collect();
        let current = roots.pop().unwrap();
        let norm: Normalizer = if args[6] == "email" { normalize::email } else { normalize::compact_uppercase };
        let (bc, key) = (&args[4], &args[5]);
        let index = BlindIndex::new(current, [(bc.clone(), key.clone(), norm)]).with_previous_keys(roots);
        if args[1] == "db-blind-register" {
            let g = index.current_generation();
            skilj_core::db::register_blind_tag(&pool, bc, &BlindTagDeclaration {
                tag_key: key.clone(),
                normalizer_version: 1,
                erasure: Erasure::WithSubject { subject_key: "customer".into(), subject_tag: "customer".into() },
                key_fingerprint: index.fingerprint(bc, key, g),
                key_generation: g,
            }, jiff::Timestamp::now()).await.unwrap();
        } else {
            let from: u32 = args[7].parse().unwrap();
            let fingerprint = index.fingerprint(bc, key, from + 1).unwrap();
            let wrap = |tag: &str| -> skilj_core::error::Result<String> { Ok(index.wrap(bc, key, from + 1, tag)?) };
            let rotated = skilj_core::db::rotate_blind_tag(&pool, bc, key, from, &wrap, &fingerprint).await.unwrap();
            println!("{rotated}");
        }
        return;
    }
    if args[1] == "blind" {
        use skilj_core::blind::{normalize, BlindIndex, BlindIndexKey, Normalizer};
        let mut roots: Vec<BlindIndexKey> = args[2]
            .split(',')
            .map(|h| BlindIndexKey::from_bytes(unhex(h).try_into().unwrap()))
            .collect();
        let current = roots.pop().unwrap();
        let norm: Normalizer = if args[5] == "email" { normalize::email } else { normalize::compact_uppercase };
        let index = BlindIndex::new(current, [(args[3].clone(), args[4].clone(), norm)]).with_previous_keys(roots);
        let generation: u32 = args[6].parse().unwrap();
        index.observe_generation(&args[3], &args[4], generation);
        for value in &args[7..] {
            println!("{}", index.blind(&args[3], &args[4], value).unwrap());
        }
        println!("{}", index.fingerprint(&args[3], &args[4], generation).unwrap());
        return;
    }
    if args[1] == "legacy-wrap" {
        let master = skilj_core::encryption::EncryptionMasterKey::from_bytes(unhex(&args[2]).try_into().unwrap());
        let (data_key, wrapped, nonce) = skilj_core::encryption::try_generate_and_wrap_data_key(&master).unwrap();
        println!("{}", serde_json::json!({"wrapped": hex(&wrapped), "nonce": hex(&nonce),
                                          "ciphertext": skilj_core::encryption::encrypt_leaf(&data_key, &args[3])}));
        return;
    }
    if args[1] == "reserved-schemas" {
        let names = ["EventRetracted", "EventDoubted", "DoubtLifted"];
        // The schema text skilj registers each under (serde_json::to_string
        // of the schemars schema).
        let schemas: serde_json::Map<String, serde_json::Value> = names
            .iter()
            .map(|n| {
                let schema = skilj_core::retraction::reserved_event_type_schema(n).unwrap();
                (n.to_string(), serde_json::Value::String(serde_json::to_string(&schema).unwrap()))
            })
            .collect();
        println!("{}", serde_json::Value::Object(schemas));
        return;
    }
    // With SKILJ_PROBE_VAULT_KEY, the key service is skilj-core's
    // VaultTransitProvider on that Transit key (VAULT_ADDR, VAULT_TOKEN), and
    // the key file argument is ignored.
    let ks = match std::env::var("SKILJ_PROBE_VAULT_KEY") {
        Ok(key) => KeyService::new(skilj_core::encryption::VaultTransitProvider::from_env(key).unwrap()),
        Err(_) => KeyService::new(KeyFileProvider::open(&args[1]).unwrap()),
    };
    let ks = match std::env::var("SKILJ_PROBE_LEGACY_KEY") {
        Ok(h) => ks.with_legacy_master_key(skilj_core::encryption::EncryptionMasterKey::from_bytes(
            unhex(&h).try_into().unwrap())),
        Err(_) => ks,
    };
    if args[2] == "db-rotate" {
        let pool = skilj_core::db::connect(&args[3]).await.unwrap();
        let version = skilj_core::db::rotate_master_key(
            &pool, ks.provider(), None,
            skilj_core::db::Rotation::Rotate(skilj_core::encryption::trail::RotationReason::Requested),
            false, None, None,
        ).await.unwrap();
        println!("{}", version.unwrap());
        return;
    }
    if args[2] == "db-rewrap" {
        let pool = skilj_core::db::connect(&args[3]).await.unwrap();
        let key = skilj_core::db::bounded_context_key(&pool, &args[4]).await.unwrap();
        let target = ks.provider_for(key.as_deref()).unwrap();
        let state = skilj_core::db::master_key_state(&pool, target.name()).await.unwrap().unwrap();
        match skilj_core::db::rewrap_data_keys_once(
            &pool, &args[4], &ks, target.as_ref(), state.version, state.rotated_at, None,
        ).await.unwrap() {
            None => println!("held"),
            Some(outcome) => println!("{} {}", outcome.rewrapped, outcome.unreadable),
        }
        return;
    }
    if args[2] == "db-retire" {
        let pool = skilj_core::db::connect(&args[3]).await.unwrap();
        let key = (args[4] != "-").then(|| args[4].as_str());
        let provider = ks.provider_for(key).unwrap();
        let state = skilj_core::db::master_key_state(&pool, provider.name()).await.unwrap().unwrap();
        let retired = skilj_core::db::retire_master_key_versions(&pool, &ks, provider.as_ref(), state.version)
            .await.unwrap();
        println!("{retired}");
        return;
    }
    if args[2] == "db-assign" {
        let pool = skilj_core::db::connect(&args[3]).await.unwrap();
        let state = skilj_core::db::assign_encryption_key(&pool, &ks, &args[4], Some(&args[5]), true, None)
            .await.unwrap();
        println!("{}", state.provider);
        return;
    }
    if args[2].starts_with("db-secret-") {
        use skilj_core::error::SkiljRejection;
        use skilj_core::secrets::SecretValue;
        let pool = skilj_core::db::connect(&args[3]).await.unwrap();
        let now = jiff::Timestamp::now();
        let micros = |t: Option<jiff::Timestamp>| t.map(|t| t.as_microsecond());
        match args[2].as_str() {
            "db-secret-put" => {
                let expires = args.get(7).map(|m| jiff::Timestamp::from_microsecond(m.parse().unwrap()).unwrap());
                let secret = skilj_core::db::put_secret_value(
                    &pool, &args[4], &args[5], &SecretValue::new(args[6].clone()), expires, &ks, now,
                ).await.unwrap();
                println!("{}", secret.version);
            }
            "db-secret-fetch" => {
                match skilj_core::db::fetch_secret_value(&pool, &args[4], &args[5], &args[6], &ks, now).await {
                    Ok(value) => println!("{}", value.expose()),
                    Err(e) => println!("error: {}", e.code()),
                }
            }
            "db-secret-revoke" => match skilj_core::db::revoke_secret(&pool, &args[4], &args[5], now).await {
                Ok(secret) => println!("{}", secret.version),
                Err(e) => println!("error: {}", e.code()),
            },
            "db-secret-grant" => {
                let grant = skilj_core::db::grant_secret_access(&pool, &args[4], &args[5], &args[6], now)
                    .await.unwrap();
                println!("{}", grant.id);
            }
            "db-secret-list" => {
                let listed: Vec<serde_json::Value> = skilj_core::db::list_active_secrets(&pool, &args[4])
                    .await.unwrap()
                    .into_iter()
                    .map(|s| serde_json::json!({
                        "name": s.name, "version": s.version, "status": s.status.as_str(),
                        "expires_at": micros(s.expires_at), "last_read_at": micros(s.last_read_at),
                        "last_read_by": s.last_read_by,
                    }))
                    .collect();
                println!("{}", serde_json::Value::Array(listed));
            }
            other => panic!("unknown mode {other}"),
        }
        return;
    }
    if args[2].starts_with("db-blob-") {
        use futures_util::StreamExt;
        let pool = skilj_core::db::connect(&args[3]).await.unwrap();
        let store: Box<dyn skilj_core::blob::BlobStore> = match std::env::var("SKILJ_PROBE_S3_BUCKET") {
            Ok(bucket) => Box::new(skilj_blob_s3::S3BlobStore::from_env(
                &bucket, &std::env::var("SKILJ_PROBE_S3_PREFIX").unwrap_or_default()).unwrap()),
            Err(_) => Box::new(skilj_core::db::PostgresBlobStore::new(pool.clone())),
        };
        let store = store.as_ref();
        if args[2] == "db-blob-upload" {
            let subject = (args[5] != "-").then(|| skilj_core::db::BlobSubject {
                subject_key: &args[5],
                subject_value: &args[6],
                key_service: &ks,
            });
            let bytes = futures_util::stream::iter(vec![Ok(std::fs::read(&args[7]).unwrap())]).boxed();
            let reference = skilj_core::db::upload_blob(
                &pool, store, &args[4], "application/octet-stream", bytes,
                skilj_core::blob::DEFAULT_MAX_BLOB_BYTES, subject, jiff::Timestamp::now(),
            ).await.unwrap();
            println!("{}", serde_json::to_string(&reference).unwrap());
        } else {
            match skilj_core::db::read_blob(&pool, store, &args[4], &args[5], Some(&ks)).await.unwrap() {
                None => println!("none"),
                Some((_, mut stream)) => {
                    let mut out = Vec::new();
                    while let Some(chunk) = stream.next().await {
                        match chunk {
                            Ok(chunk) => out.extend(chunk),
                            Err(e) => { println!("error: {e}"); return; }
                        }
                    }
                    println!("{}", hex(&out));
                }
            }
        }
        return;
    }
    if args[2].starts_with("db-") {
        let pool = skilj_core::db::connect(&args[3]).await.unwrap();
        let (_, _, data_key) = skilj_core::db::get_or_create_encryption_key(&pool, &args[4], &args[5], &args[6], &ks)
            .await.unwrap();
        match args[2].as_str() {
            "db-encrypt" => println!("{}", skilj_core::encryption::encrypt_leaf(&data_key, &args[7])),
            _ => println!("{}", skilj_core::encryption::decrypt_leaf(&data_key, &args[7]).unwrap()),
        }
        return;
    }
    let fields = fields(&args[3]);
    match args[2].as_str() {
        "encrypt" => {
            let payload = &args[4];
            let subjects = skilj_core::event_store::try_sensitive_field_subjects(&fields, payload).unwrap();
            let mut keys = HashMap::new();
            let mut out_keys = serde_json::Map::new();
            for (k, v) in subjects {
                let (data_key, wrapped) = ks.generate().await.unwrap();
                out_keys.insert(format!("{k}/{v}"), serde_json::json!({"version": wrapped.version, "wrapped": hex(&wrapped.ciphertext)}));
                keys.insert((k, v), data_key);
            }
            let bc = BoundedContext {
                name: "probe".into(), status: BoundedContextStatus::Active, created_at: jiff::Timestamp::now(),
                created_by: skilj_core::bootstrap::ContextCreator::SystemCreator, template: None,
            };
            let protected = skilj_core::event_store::try_protect_sensitive_fields(&fields, payload, |k, v| {
                (EncryptionKey { bounded_context: bc.clone(), subject_key: k.into(), subject_value: v.into(),
                                 status: EncryptionKeyStatus::Active, created_at: jiff::Timestamp::now(), destroyed_at: None },
                 keys[&(k.to_string(), v.to_string())].clone())
            }).unwrap();
            println!("{}", serde_json::json!({"payload": protected.payload, "keys": out_keys}));
        }
        "decrypt" => {
            let payload = &args[4];
            let wraps: serde_json::Map<String, serde_json::Value> = serde_json::from_str(&args[5]).unwrap();
            let mut keys = HashMap::new();
            for (subject, w) in wraps {
                let wrapped = unhex(w["wrapped"].as_str().unwrap());
                let key = ks.unwrap(StoredWrap { provider: Some("file"), version: Some(w["version"].as_u64().unwrap() as u32),
                                                 ciphertext: &wrapped, nonce: None }).await.unwrap();
                keys.insert(subject, key);
            }
            let revealed = skilj_core::event_store::reveal_sensitive_fields(&fields, payload, |k, v| keys.get(&format!("{k}/{v}")).cloned()).unwrap();
            println!("{revealed}");
        }
        other => panic!("unknown mode {other}"),
    }
}
