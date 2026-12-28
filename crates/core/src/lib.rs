pub mod config;
pub mod export;
pub mod fetcher;
pub mod fetchers;
pub mod i18n;
pub mod limits;
pub mod ports_spec;
pub mod result;
pub mod scanner;
pub mod target;

use std::fmt;
use thiserror::Error;

/// Problema che rende un target non valido (vedi `CoreError::InvalidTarget`).
/// Il `Display` e in inglese: i testi per l'utente si traducono a video con
/// `i18n::describe_error` (vedi `docs/I18N.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetProblem {
    /// Il token non e un indirizzo IPv4 valido (solo IPv4 e supportato).
    NotIpv4,
    /// Range malformato o con inizio dopo la fine.
    InvalidRange,
    /// Notazione CIDR non valida.
    InvalidCidr,
    /// Il CIDR non contiene alcun host (intervallo vuoto).
    EmptyRange,
}

impl fmt::Display for TargetProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            TargetProblem::NotIpv4 => "not a valid IPv4 address (only IPv4 is supported)",
            TargetProblem::InvalidRange => "invalid range",
            TargetProblem::InvalidCidr => "invalid CIDR",
            TargetProblem::EmptyRange => "empty range",
        };
        f.write_str(text)
    }
}

/// Errori del crate core. I messaggi `Display` sono in inglese (testi
/// neutri per registri e libreria); CLI e GUI li traducono a video con
/// `i18n::describe_error`.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("invalid target {token}: {problem}")]
    InvalidTarget {
        token: String,
        problem: TargetProblem,
    },
    #[error("too many addresses: {0}")]
    TooManyTargets(usize),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serialize(String),
}

pub type Result<T> = std::result::Result<T, CoreError>;
