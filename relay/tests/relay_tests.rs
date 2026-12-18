use chrono::{Duration, Utc};
use ctx_protocol::error::ErrorCode;
use ctx_relay::{RendezvousRelay, MAX_FAILED_ATTEMPTS};

#[test]
fn relay_enforces_independent_mailbox_expiry_one_time_replay_and_attempt_lockout() {
    let mut relay = RendezvousRelay::new(false);
    let now = Utc::now();

    let ciphertext = b"opaque-aead-ciphertext-never-plaintext".to_vec();
    let inv = relay
        .create_mailbox(ciphertext.clone(), Duration::minutes(5), now)
        .expect("create mailbox");

    // Public mailbox ID is completely independent of invitation auth secret.
    assert_ne!(inv.mailbox_id, inv.auth_secret_hex);

    // Metadata observes only minimal rate-limit fields.
    let meta = relay.observed_metadata(&inv.mailbox_id).expect("meta");
    assert_eq!(meta.payload_bytes, ciphertext.len());
    assert!(!meta.consumed);

    // Wrong peer secret fails and increments attempt counter.
    let bad = relay
        .claim_mailbox(&inv.mailbox_id, "0000", now)
        .expect_err("wrong secret rejected");
    assert_eq!(bad.code, ErrorCode::Unauthorized);

    // Valid claim succeeds once, then replay is rejected!
    let claimed = relay
        .claim_mailbox(&inv.mailbox_id, &inv.auth_secret_hex, now)
        .expect("claim ok");
    assert_eq!(claimed.ciphertext, ciphertext);

    let duplicate_claim = relay
        .claim_mailbox(&inv.mailbox_id, &inv.auth_secret_hex, now)
        .expect_err("replay must fail");
    assert_eq!(duplicate_claim.code, ErrorCode::Unauthorized);

    // Expiry enforcement.
    let inv2 = relay
        .create_mailbox(b"ct2".to_vec(), Duration::seconds(30), now)
        .expect("mb2");
    let expired = relay
        .claim_mailbox(
            &inv2.mailbox_id,
            &inv2.auth_secret_hex,
            now + Duration::seconds(60),
        )
        .expect_err("expired invitation must fail");
    assert_eq!(expired.code, ErrorCode::Unauthorized);

    // Bounded brute-force lockout after MAX_FAILED_ATTEMPTS.
    let inv3 = relay
        .create_mailbox(b"ct3".to_vec(), Duration::minutes(5), now)
        .expect("mb3");
    for _ in 0..MAX_FAILED_ATTEMPTS {
        let _ = relay.claim_mailbox(&inv3.mailbox_id, "wrong", now);
    }
    let locked = relay
        .claim_mailbox(&inv3.mailbox_id, &inv3.auth_secret_hex, now)
        .expect_err("locked mailbox must reject even valid secret");
    assert_eq!(locked.code, ErrorCode::PolicyBlocked);
}
