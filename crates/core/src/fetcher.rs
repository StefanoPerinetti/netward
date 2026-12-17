use crate::{config::ScanConfig, result::FetchValue};
use async_trait::async_trait;
use std::net::IpAddr;
use tokio_util::sync::CancellationToken;

/// Contesto condiviso passato a ogni fetcher.
pub struct ScanContext {
    pub config: ScanConfig,
    pub cancel: CancellationToken,
}

/// Un fetcher raccoglie un'informazione su un singolo IP.
#[async_trait]
pub trait Fetcher: Send + Sync {
    /// Nome stabile, usato come chiave in HostResult.values.
    fn name(&self) -> &'static str;
    /// Raccoglie il dato. Non deve mai andare in panic.
    async fn fetch(&self, ip: IpAddr, ctx: &ScanContext) -> FetchValue;
}
