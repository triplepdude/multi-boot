//! The configuration the helper is given, as a flat `KEY=value` file.
//!
//! Deliberately not TOML. This file is read inside an initramfs by a binary whose size
//! matters, the whole schema is six keys, and `KEY=value` is also directly sourceable
//! by the shell hooks that sit alongside this binary — `oubliette-initqueue.sh` reads
//! the same file with `.` to get `OUBLIETTE_MAPPER`. One format, two readers, no parser
//! dependency.
//!
//! Everything in it is public information. It is the same data the on-stick manifest
//! carries, which is to say: what is needed to attempt an unlock at all, and nothing
//! about which containers exist. See `docs/ARCHITECTURE.md`.

use oubliette_vault::{KdfParams, VAULT_SALT_LEN};

/// Parsed configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Filesystem UUID of the payload partition, used to find the stick.
    pub payload_uuid: String,
    /// 1-based GPT partition number of the persistence partition.
    pub persistence_partition: u32,
    /// Number of vault slots.
    pub vault_slots: usize,
    /// Public vault salt.
    pub vault_salt: [u8; VAULT_SALT_LEN],
    /// Vault wrapping KDF parameters.
    pub kdf: KdfParams,
    /// Device-mapper name to use when opening.
    pub mapper: String,
}

/// Why a configuration was rejected.
#[derive(Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// A required key was absent.
    Missing(&'static str),
    /// A key's value could not be parsed.
    Invalid {
        /// The key.
        key: &'static str,
        /// What was wrong.
        why: String,
    },
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigError::Missing(k) => write!(f, "{k} is missing from the configuration"),
            ConfigError::Invalid { key, why } => write!(f, "{key}: {why}"),
        }
    }
}

/// Decode lowercase hex. Hand-written to avoid a dependency for 32 bytes.
fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in b.chunks(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
    }
    Some(out)
}

impl Config {
    /// Parse a `KEY=value` document.
    ///
    /// Blank lines and `#` comments are skipped, values may be single- or
    /// double-quoted (because the same file is sourced by the shell hooks), and
    /// unknown keys are ignored so a newer provisioner can add one without breaking an
    /// older helper already sitting in an initramfs.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let mut payload_uuid = None;
        let mut persistence_partition = None;
        let mut vault_slots = None;
        let mut vault_salt = None;
        let mut m_cost = None;
        let mut t_cost = None;
        let mut p_cost = None;
        let mut mapper = None;

        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, raw)) = line.split_once('=') else {
                continue;
            };
            let key = key.trim();
            let value = raw.trim().trim_matches('"').trim_matches('\'');
            match key {
                "OUBLIETTE_PAYLOAD_UUID" => payload_uuid = Some(value.to_string()),
                "OUBLIETTE_PERSISTENCE_PARTITION" => {
                    persistence_partition =
                        Some(value.parse::<u32>().map_err(|e| ConfigError::Invalid {
                            key: "OUBLIETTE_PERSISTENCE_PARTITION",
                            why: e.to_string(),
                        })?)
                }
                "OUBLIETTE_VAULT_SLOTS" => {
                    vault_slots =
                        Some(value.parse::<usize>().map_err(|e| ConfigError::Invalid {
                            key: "OUBLIETTE_VAULT_SLOTS",
                            why: e.to_string(),
                        })?)
                }
                "OUBLIETTE_VAULT_SALT" => {
                    let bytes = unhex(value).ok_or(ConfigError::Invalid {
                        key: "OUBLIETTE_VAULT_SALT",
                        why: "not lowercase hex".into(),
                    })?;
                    if bytes.len() != VAULT_SALT_LEN {
                        return Err(ConfigError::Invalid {
                            key: "OUBLIETTE_VAULT_SALT",
                            why: format!("expected {VAULT_SALT_LEN} bytes, got {}", bytes.len()),
                        });
                    }
                    let mut salt = [0u8; VAULT_SALT_LEN];
                    salt.copy_from_slice(&bytes);
                    vault_salt = Some(salt);
                }
                "OUBLIETTE_KDF_M_COST_KIB" => {
                    m_cost = Some(value.parse::<u32>().map_err(|e| ConfigError::Invalid {
                        key: "OUBLIETTE_KDF_M_COST_KIB",
                        why: e.to_string(),
                    })?)
                }
                "OUBLIETTE_KDF_T_COST" => {
                    t_cost = Some(value.parse::<u32>().map_err(|e| ConfigError::Invalid {
                        key: "OUBLIETTE_KDF_T_COST",
                        why: e.to_string(),
                    })?)
                }
                "OUBLIETTE_KDF_P_COST" => {
                    p_cost = Some(value.parse::<u32>().map_err(|e| ConfigError::Invalid {
                        key: "OUBLIETTE_KDF_P_COST",
                        why: e.to_string(),
                    })?)
                }
                "OUBLIETTE_MAPPER" => mapper = Some(value.to_string()),
                // Ignored on purpose: a newer provisioner may write keys this helper
                // does not know, and an initramfs is awkward to update.
                _ => {}
            }
        }

        Ok(Config {
            payload_uuid: payload_uuid.ok_or(ConfigError::Missing("OUBLIETTE_PAYLOAD_UUID"))?,
            persistence_partition: persistence_partition
                .ok_or(ConfigError::Missing("OUBLIETTE_PERSISTENCE_PARTITION"))?,
            vault_slots: vault_slots.ok_or(ConfigError::Missing("OUBLIETTE_VAULT_SLOTS"))?,
            vault_salt: vault_salt.ok_or(ConfigError::Missing("OUBLIETTE_VAULT_SALT"))?,
            kdf: KdfParams {
                m_cost_kib: m_cost.unwrap_or_else(|| KdfParams::default().m_cost_kib),
                t_cost: t_cost.unwrap_or_else(|| KdfParams::default().t_cost),
                p_cost: p_cost.unwrap_or_else(|| KdfParams::default().p_cost),
            },
            mapper: mapper.unwrap_or_else(|| "oubliette".to_string()),
        })
    }

    /// Render the file provisioning writes.
    pub fn render(&self) -> String {
        let salt: String = self.vault_salt.iter().map(|b| format!("{b:02x}")).collect();
        format!(
            "# oubliette boot configuration. Written by `oubliette provision`.\n\
             #\n\
             # Everything here is public: it is what is needed to attempt an unlock at\n\
             # all, and says nothing about which containers exist or what they are for.\n\
             # Sourceable by the shell hooks as well as parsed by oubliette-unlock.\n\
             OUBLIETTE_PAYLOAD_UUID={}\n\
             OUBLIETTE_PERSISTENCE_PARTITION={}\n\
             OUBLIETTE_VAULT_SLOTS={}\n\
             OUBLIETTE_VAULT_SALT={}\n\
             OUBLIETTE_KDF_M_COST_KIB={}\n\
             OUBLIETTE_KDF_T_COST={}\n\
             OUBLIETTE_KDF_P_COST={}\n\
             OUBLIETTE_MAPPER={}\n",
            self.payload_uuid,
            self.persistence_partition,
            self.vault_slots,
            salt,
            self.kdf.m_cost_kib,
            self.kdf.t_cost,
            self.kdf.p_cost,
            self.mapper,
        )
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test that cannot assert is not a test"
)]
mod tests {
    use super::*;

    const SALT_HEX: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    fn full() -> String {
        format!(
            "OUBLIETTE_PAYLOAD_UUID=1A2B-3C4D\n\
             OUBLIETTE_PERSISTENCE_PARTITION=3\n\
             OUBLIETTE_VAULT_SLOTS=8\n\
             OUBLIETTE_VAULT_SALT={SALT_HEX}\n\
             OUBLIETTE_KDF_M_COST_KIB=262144\n\
             OUBLIETTE_KDF_T_COST=4\n\
             OUBLIETTE_KDF_P_COST=1\n\
             OUBLIETTE_MAPPER=oubliette\n"
        )
    }

    #[test]
    fn parses_a_complete_file() {
        let c = Config::parse(&full()).expect("parse");
        assert_eq!(c.payload_uuid, "1A2B-3C4D");
        assert_eq!(c.persistence_partition, 3);
        assert_eq!(c.vault_slots, 8);
        assert_eq!(c.kdf.m_cost_kib, 262144);
        assert_eq!(c.mapper, "oubliette");
        assert_eq!(c.vault_salt[0], 0x00);
        assert_eq!(c.vault_salt[1], 0x11);
        assert_eq!(c.vault_salt[31], 0xff);
    }

    #[test]
    fn round_trips_through_render() {
        let c = Config::parse(&full()).expect("parse");
        let back = Config::parse(&c.render()).expect("reparse");
        assert_eq!(c, back);
    }

    #[test]
    fn the_rendered_file_is_sourceable_by_the_shell_hooks() {
        // oubliette-initqueue.sh reads this with `.`, so every line must be a plain
        // assignment or a comment -- no TOML tables, no bare words.
        let c = Config::parse(&full()).expect("parse");
        for line in c.render().lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            assert!(line.contains('='), "not a shell assignment: {line}");
            let key = line.split('=').next().expect("a key");
            assert!(
                key.chars().all(|ch| ch.is_ascii_uppercase() || ch == '_'),
                "key is not a shell-safe identifier: {key}"
            );
            assert!(
                !line.contains(' '),
                "unquoted space would break sourcing: {line}"
            );
        }
    }

    #[test]
    fn tolerates_comments_blank_lines_and_quotes() {
        let text = format!(
            "# a comment\n\n  OUBLIETTE_PAYLOAD_UUID=\"1A2B-3C4D\"  \n\
             OUBLIETTE_PERSISTENCE_PARTITION='3'\n\
             OUBLIETTE_VAULT_SLOTS=8\nOUBLIETTE_VAULT_SALT={SALT_HEX}\n"
        );
        let c = Config::parse(&text).expect("parse");
        assert_eq!(c.payload_uuid, "1A2B-3C4D");
        assert_eq!(c.persistence_partition, 3);
    }

    #[test]
    fn unknown_keys_are_ignored_so_a_newer_provisioner_does_not_break_us() {
        // This binary lives in someone's initramfs and is awkward to update.
        let text = format!(
            "OUBLIETTE_PAYLOAD_UUID=X\nOUBLIETTE_PERSISTENCE_PARTITION=3\nOUBLIETTE_VAULT_SLOTS=8\n\
             OUBLIETTE_VAULT_SALT={SALT_HEX}\nOUBLIETTE_SOMETHING_NEW=hello\n"
        );
        Config::parse(&text).expect("an unknown key must not be fatal");
    }

    #[test]
    fn kdf_defaults_are_used_when_absent() {
        let text = format!(
            "OUBLIETTE_PAYLOAD_UUID=X\nOUBLIETTE_PERSISTENCE_PARTITION=3\nOUBLIETTE_VAULT_SLOTS=8\n\
             OUBLIETTE_VAULT_SALT={SALT_HEX}\n"
        );
        let c = Config::parse(&text).expect("parse");
        assert_eq!(c.kdf, KdfParams::default());
        assert_eq!(c.mapper, "oubliette");
    }

    #[test]
    fn a_missing_required_key_names_itself() {
        let text = format!(
            "OUBLIETTE_PERSISTENCE_PARTITION=3\nOUBLIETTE_VAULT_SLOTS=8\nOUBLIETTE_VAULT_SALT={SALT_HEX}\n"
        );
        assert_eq!(
            Config::parse(&text).expect_err("should fail"),
            ConfigError::Missing("OUBLIETTE_PAYLOAD_UUID")
        );
    }

    #[test]
    fn a_bad_salt_is_rejected_with_the_reason() {
        for bad in ["abcd", "zz", &"a".repeat(63)] {
            let text = format!(
                "OUBLIETTE_PAYLOAD_UUID=X\nOUBLIETTE_PERSISTENCE_PARTITION=3\nOUBLIETTE_VAULT_SLOTS=8\n\
                 OUBLIETTE_VAULT_SALT={bad}\n"
            );
            let err = Config::parse(&text).expect_err("should fail");
            assert!(
                matches!(
                    err,
                    ConfigError::Invalid {
                        key: "OUBLIETTE_VAULT_SALT",
                        ..
                    }
                ),
                "{err:?}"
            );
        }
    }

    #[test]
    fn unhex_round_trips_and_rejects_garbage() {
        assert_eq!(unhex("00ff10"), Some(vec![0x00, 0xff, 0x10]));
        assert_eq!(unhex(""), Some(vec![]));
        assert_eq!(unhex("abc"), None, "odd length");
        assert_eq!(unhex("zz"), None, "not hex");
    }
}
