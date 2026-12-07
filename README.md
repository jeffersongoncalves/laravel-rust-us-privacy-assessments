![Laravel Rust US Privacy Assessments](banners/laravel-rust-us-privacy-assessments.png)

# Laravel Rust US Privacy Assessments

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-rust-us-privacy-assessments?style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-us-privacy-assessments/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-rust-us-privacy-assessments/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-us-privacy-assessments/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-rust-us-privacy-assessments?style=flat-square)](LICENSE.md)

Data protection assessments under the US state privacy laws for [Laravel for Rust](https://laravel.com/rust). The state laws require one for processing that presents a heightened risk of harm to consumers: targeted advertising, sale of personal data, profiling and sensitive data. For each one the crate lets you:

- describe the processing, its benefits, and its necessity and proportionality;
- score the risks (likelihood x impact, 1 to 3, LINDDUN threats) before and after the safeguards;
- approve it, and review it periodically (yearly by default, as Colorado expects for profiling).

[`candidates`] lists the [laravel-rust-us-privacy-notices](https://github.com/jeffersongoncalves/laravel-rust-us-privacy-notices) activities that still need an assessment.

Rust port of [jeffersongoncalves/laravel-us-privacy-assessments](https://github.com/jeffersongoncalves/laravel-us-privacy-assessments).

> Laravel for Rust is in beta (0.x). This crate follows it and may break with it until 1.0.
>
> This crate gives you tooling. It does not make you compliant on its own.

## Installation

```toml
[dependencies]
laravel-rust-us-privacy = { git = "https://github.com/jeffersongoncalves/laravel-rust-us-privacy" }
laravel-rust-us-privacy-notices = { git = "https://github.com/jeffersongoncalves/laravel-rust-us-privacy-notices" }
laravel-rust-us-privacy-assessments = { git = "https://github.com/jeffersongoncalves/laravel-rust-us-privacy-assessments" }
```

```rust
providers.add(UsPrivacyServiceProvider::new().model(/* ... */));
providers.add(laravel_rust_us_privacy_notices::UsPrivacyNoticesServiceProvider);
providers.add(laravel_rust_us_privacy_assessments::UsPrivacyAssessmentsServiceProvider); // migration + us-privacy:assessments
```

| Env | Default | |
|---|---|---|
| `US_PRIVACY_ASSESSMENTS_REVIEW_EVERY` | `1 year` | Next review after approval (any span: `6 months`, `P1Y`) |

## Usage

```rust
use laravel_rust_us_privacy_assessments::{self as assessments, Content, Risk, Threat};

for candidate in assessments::candidates().await? {
    // candidate.activity, candidate.reasons: targeted_advertising, sale, profiling, sensitive_data
}

let mut assessment = assessments::draft(Content {
    title: "Precise location".into(),
    processing_activity_id: Some(activity.id),
    benefits: Some("Faster deliveries".into()),
    necessity: Some("Only while the order is on its way".into()),
    risks: vec![Risk::new("Location leak", 2, 3)
        .threat(Threat::DataDisclosure)
        .mitigated("Coarse location after delivery", 1, 3)],
    ..Content::default()
}).await?;

assessments::approve(&mut assessment, "Privacy team").await?; // needs at least one risk
assessments::revise(&mut assessment, content).await?;          // back to draft
assessments::due_for_review().await?;
assessments::export(&assessment).await?;                       // JSON, each risk with its levels
```

```bash
your-app us-privacy:assessments          # assessments + activities still missing one
your-app us-privacy:assessments --json
```

## Errors

Every async function returns `laravel::Result`: query errors, a likelihood or impact outside 1..=3, or approving an assessment without risks.

## Testing

```bash
cargo test
```

On Windows, run the database tests in Docker (`rust:1`); SQLite paths on `D:\` trip the test database.

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
