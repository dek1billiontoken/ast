//! SQLite setup, seeding and reset.
//!
//! ⚠️ VULNERABLE BY DESIGN: passwords are stored as MD5 hashes (RedDog target:
//! weak hashing / insecure crypto). Queries elsewhere are built by string
//! concatenation (SQL injection).

use rusqlite::Connection;
use std::sync::Mutex;

pub struct Db {
    pub conn: Mutex<Connection>,
}

impl Db {
    pub fn open() -> Db {
        let conn = Connection::open(crate::config::DB_PATH).expect("open sqlite");
        let db = Db {
            conn: Mutex::new(conn),
        };
        db.seed();
        db
    }

    /// Drop and recreate all tables, then insert the demo data.
    pub fn seed(&self) {
        let c = self.conn.lock().unwrap();
        c.execute_batch(
            r#"
            DROP TABLE IF EXISTS users;
            DROP TABLE IF EXISTS products;
            DROP TABLE IF EXISTS reviews;

            CREATE TABLE users (
                id       INTEGER PRIMARY KEY,
                username TEXT,
                password TEXT,          -- MD5 hash (insecure, by design)
                email    TEXT,
                role     TEXT,
                api_key  TEXT,          -- "secret" field exposed via IDOR
                ssn      TEXT
            );

            CREATE TABLE products (
                id    INTEGER PRIMARY KEY,
                name  TEXT,
                price REAL,
                descr TEXT
            );

            CREATE TABLE reviews (
                id         INTEGER PRIMARY KEY,
                product_id INTEGER,
                author     TEXT,
                body       TEXT,        -- rendered unescaped (stored XSS)
                created_at TEXT
            );
            "#,
        )
        .expect("create schema");

        // md5("admin123") etc. computed inline so seed matches the login check.
        let seed_user =
            |username: &str, pw: &str, email: &str, role: &str, api: &str, ssn: &str| {
                let hash = format!("{:x}", md5::compute(pw));
                c.execute(
                    "INSERT INTO users (username, password, email, role, api_key, ssn) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    rusqlite::params![username, hash, email, role, api, ssn],
                )
                .unwrap();
            };
        seed_user(
            "admin",
            "admin123",
            "admin@ast.local",
            "admin",
            "sk_admin_7f3c9a1b2d4e",
            "123-45-6789",
        );
        seed_user(
            "alice",
            "password1",
            "alice@ast.local",
            "user",
            "sk_user_a11ce0001",
            "222-33-4444",
        );
        seed_user(
            "bob",
            "hunter2",
            "bob@ast.local",
            "user",
            "sk_user_b0b00002",
            "555-66-7777",
        );

        c.execute_batch(
            r#"
            INSERT INTO products (name, price, descr) VALUES
              ('Red Hoodie', 39.90, 'Comfy cotton hoodie'),
              ('Blue Mug',    9.50, 'Ceramic 350ml mug'),
              ('Green Cap',  14.00, 'Adjustable snapback');

            INSERT INTO reviews (product_id, author, body, created_at) VALUES
              (1, 'alice', 'Love it, super warm!', '2024-01-01T10:00:00Z'),
              (2, 'bob',   'Holds coffee well.',   '2024-01-02T11:30:00Z');
            "#,
        )
        .unwrap();
    }
}
