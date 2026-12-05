use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use jose4rs::jwk::{JsonWebKey, JsonWebKeyGenerator, OutputControlLevel};
use jose4rs::jws::{AlgorithmIdentifier, JsonWebSignature};
use jose4rs::jwx::JsonWebStructure;
use std::hint::black_box;

fn claims(payload_bytes: usize) -> String {
    let prefix = concat!(
        r#"{"iss":"https://issuer.example.com","sub":"user-1234","aud":"api://orders","#,
        r#""iat":1700000000,"exp":1700000900,"jti":"token-1234","#,
        r#""scope":"orders:read orders:write","tenant":"example","context":""#,
    );
    let suffix = r#""}"#;
    let context = "x".repeat(payload_bytes - prefix.len() - suffix.len());
    format!("{prefix}{context}{suffix}")
}

fn bench_jws_verification(c: &mut Criterion) {
    let payloads = [claims(256), claims(1024)];

    for algorithm in [
        AlgorithmIdentifier::RsaUsingSha256,
        AlgorithmIdentifier::EcdsaUsingP256CurveAndSha256,
        AlgorithmIdentifier::Ed25519,
    ] {
        let generator = JsonWebKeyGenerator::for_signature(algorithm);
        let generator = if algorithm == AlgorithmIdentifier::RsaUsingSha256 {
            generator.with_key_bits(3072)
        } else {
            generator
        };
        let signing_key = generator.generate().unwrap();
        let public_key =
            JsonWebKey::from_json(signing_key.to_json(OutputControlLevel::PublicOnly)).unwrap();

        for payload in &payloads {
            let mut jws = JsonWebSignature::new();
            jws.set_algorithm(algorithm);
            jws.set_payload(payload);
            let compact = jws.compact_serialization(&signing_key).unwrap();
            let jws = JsonWebSignature::from_compact_serialization(&compact).unwrap();
            assert!(jws.verify_signature(&public_key).unwrap());
            assert_eq!(jws.unverified_payload().unwrap(), payload.as_bytes());

            c.bench_with_input(
                BenchmarkId::new(format!("jws_verify/{}", algorithm.name()), payload.len()),
                &jws,
                |b, jws| {
                    b.iter(|| {
                        black_box(jws)
                            .verify_signature(black_box(&public_key))
                            .unwrap()
                    });
                },
            );
            c.bench_with_input(
                BenchmarkId::new(
                    format!("jws_parse_verify/{}", algorithm.name()),
                    payload.len(),
                ),
                &compact,
                |b, compact| {
                    b.iter(|| {
                        let jws = JsonWebSignature::from_compact_serialization(black_box(
                            compact.as_str(),
                        ))
                        .unwrap();
                        jws.verify_signature(black_box(&public_key)).unwrap()
                    });
                },
            );
        }
    }
}

criterion_group!(benches, bench_jws_verification);
criterion_main!(benches);
