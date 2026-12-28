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

use thiserror::Error;

/// Errori del crate core.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("target non valido: {0}")]
    InvalidTarget(String),
    #[error("troppi indirizzi: {0}")]
    TooManyTargets(usize),
    #[error("errore di I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("errore di serializzazione: {0}")]
    Serialize(String),
}

pub type Result<T> = std::result::Result<T, CoreError>;
