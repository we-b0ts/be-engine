//! Exercise production bound evidence, including segment IO, catalog loading
//! and a real authenticated read of each candidate in a bounded sample.
use super::*;
use std::time::Instant;

#[test]
#[ignore = "manual release-mode observation pipeline measurement"]
fn measure_policy_observations() -> Result<()> {
    for (count, width) in [(4096, 1), (8192, 32), (8192, 512)] {
        let (_temp, artifacts, _unused, mut metadata) = setup();
        let report = artifacts.join("replay.json");
        std::fs::write(
            &report,
            serde_json::to_vec(&serde_json::json!({
                "session_id":"replay", "replay_policy":{"fingerprint":"policy"},
                "cases":[{"case_id":"case","case_dir":artifacts,"target_request_started_at":null}]
            }))?,
        )?;
        let store = WitnessStore::new_bound(&artifacts, "replay", "policy")?;
        let start = Instant::now();
        for group in 0..count / width {
            let id = format!("target-{group}");
            assert_eq!(
                store.record_target(
                    &id,
                    TargetMetadata::from_pair(&metadata),
                    &artifacts,
                    id.as_bytes()
                )?,
                ObservationRetention::Retained
            );
            let association = store.prepare_request_association(&id)?;
            for index in 0..width {
                let sequence = group * width + index + 1;
                metadata.source.sequence = Some(sequence);
                let source = format!("source-{sequence}");
                assert_eq!(
                    association.associate(&metadata, &artifacts, Some(source.as_bytes()))?,
                    AssociationOutcome::Retained
                );
            }
        }
        let retain = start.elapsed();
        let start = Instant::now();
        let preview = store.manifest()?;
        assert!(preview.complete && !preview.sealed);
        drop(preview);
        let preview = start.elapsed();
        let start = Instant::now();
        let manifest = store.sealed_manifest()?;
        let seal = start.elapsed();
        let wire = serde_json::to_vec(&manifest)?;
        assert!(wire.len() < 2048);
        let restored: WitnessManifest = serde_json::from_slice(&wire)?;
        let start = Instant::now();
        let private = verify(&report, &restored)?;
        let first = start.elapsed();
        let start = Instant::now();
        assert_eq!(private, verify(&report, &restored)?);
        let second = start.elapsed();
        let start = Instant::now();
        let mut read_count = 0;
        for (n, entry) in restored.witness_entries()?.take(1024).enumerate() {
            let witness = entry?.expand()?;
            let (source, target) = read(&private, &witness, &artifacts)?;
            assert_eq!(source, format!("source-{}", n + 1).as_bytes());
            assert_eq!(
                target.unwrap(),
                format!("target-{}", n as u64 / width).as_bytes()
            );
            read_count += 1;
        }
        assert_eq!(read_count, 1024);
        let reads = start.elapsed();
        let ms = |d: std::time::Duration| d.as_secs_f64() * 1000.0;
        println!(
            "observations={count} width={width} read={read_count} retain_ms={:.3} preview_ms={:.3} seal_ms={:.3} verify_ms={:.3} repeat_ms={:.3} reads_ms={:.3}",
            ms(retain),
            ms(preview),
            ms(seal),
            ms(first),
            ms(second),
            ms(reads)
        );
    }
    Ok(())
}
