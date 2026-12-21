use crate::{http_backend::Ctl, ohttp::Gateway};
use aih_auth::client;
use anyhow::Context;
use std::{
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const ENTRY_TTL_SECS: u64 = 30 * 24 * 3600;
const REFRESH: Duration = Duration::from_secs(600);

fn entry(gw: &Gateway, secret: &str, relay: &str, name: &str) -> anyhow::Result<Vec<u8>> {
    let keys = aih_ohttp::Keys::derive(&aih_ohttp::unhex(secret).context("bad account secret")?);
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    Ok(aih_ohttp::sign_entry(
        &keys,
        now + ENTRY_TTL_SECS,
        &gw.id(),
        relay,
        name,
    )?)
}

const TICK: Duration = Duration::from_secs(30);
const MAX_BACKOFF: Duration = Duration::from_secs(600);

fn backoff(failures: u32) -> Duration {
    TICK.saturating_mul(1 << failures.saturating_sub(1).min(5))
        .min(MAX_BACKOFF)
}

pub async fn sync_loop(gw: Arc<Gateway>, hb: Ctl) {
    let mut uploaded: Option<(Instant, String, String, String)> = None;
    let mut failures = 0u32;
    let mut retry_at = Instant::now();
    loop {
        let dir = client::default_dir();
        let signed_in = client::read(&dir).is_ok_and(|c| c.device_credential.is_some());
        let relay = crate::tunnel::tunnelled_url().map(|u| {
            u.trim_end_matches('/')
                .replacen("wss://", "https://", 1)
                .replacen("ws://", "http://", 1)
        });
        if !signed_in {
            if uploaded.take().is_some() || hb.account_code_exists() {
                hb.drop_account_code();
            }
            failures = 0;
            retry_at = Instant::now();
        } else if let Some(relay) = relay {
            let result = async {
                let (id, secret) = hb.account_code().map_err(anyhow::Error::msg)?;
                let name = hb.herd_name();
                let stale = uploaded.as_ref().is_none_or(|(at, r, i, n)| {
                    *r != relay || *i != id || *n != name || at.elapsed() >= REFRESH
                });
                if !stale || Instant::now() < retry_at {
                    return anyhow::Ok(false);
                }
                client::put_herd_entry(&dir, &entry(&gw, &secret, &relay, &name)?).await?;
                uploaded = Some((Instant::now(), relay, id, name));
                Ok(true)
            }
            .await;
            match result {
                Ok(true) => failures = 0,
                Ok(false) => {}
                Err(error) => {
                    failures += 1;
                    retry_at = Instant::now() + backoff(failures);
                    tracing::warn!(%error, "herd entry upload failed");
                }
            }
        }
        tokio::time::sleep(TICK).await;
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn upload_retries_back_off_from_thirty_seconds_to_ten_minutes() {
        let secs: Vec<u64> = (1..=8).map(|n| super::backoff(n).as_secs()).collect();
        assert_eq!(secs, vec![30, 60, 120, 240, 480, 600, 600, 600]);
    }

    #[test]
    fn the_entry_carries_the_canonical_id_and_never_the_signing_key() {
        let hb = crate::http_backend::tests::isolated();
        let gw = crate::ohttp::Gateway::new(
            "3333333333333333333333333333333333333333333333333333333333333333",
            hb.clone(),
        )
        .unwrap();
        let (_, secret) = hb.account_code().unwrap();
        let blob = super::entry(&gw, &secret, "https://relay.example", "Build runner").unwrap();
        let e = aih_ohttp::verify_entry(&blob, 0).unwrap();
        assert_eq!(e.name, "Build runner");
        let keys = aih_ohttp::Keys::derive(&aih_ohttp::unhex(&secret).unwrap());
        assert_eq!(
            (e.id, e.canonical_id, e.relay),
            (keys.id(), gw.id(), "https://relay.example".to_string())
        );
        assert!(
            !blob.windows(32).any(|w| w == keys.sig.to_bytes()),
            "no private key in the entry"
        );
        assert!(
            !blob
                .windows(32)
                .any(|w| w == aih_ohttp::unhex(&secret).unwrap().as_slice()),
            "no S_auth in the entry"
        );
        hb.drop_account_code();
    }
}
