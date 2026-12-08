//! Application configuration.
//!
//! ⚠️ VULNERABLE BY DESIGN (RedDog target: hardcoded secrets).
//! These are FAKE credentials used only so a static scanner has secrets to
//! discover. None of them are real. Never do this in production code.

/// Weak, hardcoded JWT signing secret (classic giveaway for a static scanner).
pub const JWT_SECRET: &str = "secret123";

/// Fake AWS access key id + secret (format-valid, not real).
pub const AWS_ACCESS_KEY_ID: &str = "AKIAIOSFODNN7EXAMPLE";
pub const AWS_SECRET_ACCESS_KEY: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

/// Fake third-party API token.
pub const API_TOKEN: &str = "fake_stripe_testbed_4242DEADBEEFcafe0001_DO_NOT_USE";

/// Hardcoded database password (also leaked in .env.bak).
pub const DB_PASSWORD: &str = "SuperSecretDbPass!2024";

/// Where uploaded files land (served statically AND executable — see routes/upload.rs).
pub const UPLOAD_DIR: &str = "public/uploads";

/// SQLite database file.
pub const DB_PATH: &str = "data/testbed.db";

/// Plain-text request log file.
pub const LOG_FILE: &str = "logs/requests.log";
