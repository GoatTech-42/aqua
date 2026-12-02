// AQUA_EXTRA_PROVIDERS_FILE at the process level: unset = compiled-in registry
// only; a bad file stops startup with a clear error. Own test binary so the
// env changes cannot race other tests.

use std::process::Command;

const GOOD: &str = r#"[{"id":"sandbase","base_url":"https://api.sandbase.ai/v1","key_env":"SANDBASE_API_KEY","models":[{"public":"deepseek/deepseek-v4.1-flash:free","upstream":"deepseek/deepseek-v4.1-flash:free"}],"status":"personal","alias_eligible":false}]"#;

fn write(name: &str, body: &str) -> String {
    let p = std::env::temp_dir().join(format!("aqua-extra-{}-{}.json", std::process::id(), name));
    std::fs::write(&p, body).unwrap();
    p.to_string_lossy().into_owned()
}

#[test]
fn registry_providers_identical_with_and_without_file() {
    std::env::remove_var("AQUA_EXTRA_PROVIDERS_FILE");
    let base = aqua::config::try_from_env().unwrap();
    std::env::set_var("SANDBASE_API_KEY", "sk-test");
    std::env::set_var("AQUA_EXTRA_PROVIDERS_FILE", write("good", GOOD));
    let with = aqua::config::try_from_env().unwrap();
    std::env::remove_var("AQUA_EXTRA_PROVIDERS_FILE");
    assert_eq!(with.providers.len(), base.providers.len() + 1);
    for (a, b) in base.providers.iter().zip(with.providers.iter()) {
        assert_eq!((&a.id, &a.base_url, &a.api_key, a.status, a.alias_eligible), (&b.id, &b.base_url, &b.api_key, b.status, b.alias_eligible));
        assert_eq!(a.models.len(), b.models.len());
    }
    assert!(base.providers.iter().all(|p| p.alias_eligible));
    let sb = with.providers.last().unwrap();
    assert_eq!(sb.id, "sandbase");
    assert!(!sb.alias_eligible);
    assert_eq!(sb.api_key, "sk-test");
}

#[test]
fn missing_file_is_an_error_not_a_silent_skip() {
    std::env::set_var("AQUA_EXTRA_PROVIDERS_FILE", "/nonexistent/aqua-providers.json");
    let e = aqua::config::try_from_env().err().expect("must fail");
    std::env::remove_var("AQUA_EXTRA_PROVIDERS_FILE");
    assert!(e.contains("cannot read"), "{e}");
}

#[test]
fn bad_file_fails_service_start_with_clear_error() {
    let bad = write("bad", &GOOD.replace("https://", "http://"));
    let out = Command::new(env!("CARGO_BIN_EXE_aqua"))
        .env("AQUA_EXTRA_PROVIDERS_FILE", &bad)
        .env("AQUA_BIND", "127.0.0.1:0")
        .output()
        .unwrap();
    assert!(!out.status.success(), "service must not start");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("AQUA_EXTRA_PROVIDERS_FILE") && err.contains("https://"), "{err}");
}
