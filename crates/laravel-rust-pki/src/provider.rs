//! Service provider registering [`crate::PkiConfig`] and [`crate::PkiService`].

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;

use crate::config::PkiConfig;
use crate::service::PkiService;

/// Discovers [`PkiConfig`] and binds [`PkiService`] as a singleton in the Laravel container.
///
/// ```
/// use laravel::Application;
/// use laravel_rust_pki::PkiServiceProvider;
///
/// let _app = Application::configure()
///     .with_providers(|providers| {
///         providers.add(PkiServiceProvider::new());
///     })
///     .create();
/// ```
#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
pub struct PkiServiceProvider;

impl PkiServiceProvider {
    /// Creates the Laravel service provider.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl ServiceProvider for PkiServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.singleton(|app: Container| async move {
            PkiService::new(app.config().section::<PkiConfig>().clone())
                .map_err(|error| laravel::abort_with(500, error.to_string()))
        });
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        app.resolve::<PkiService>().await?;
        Ok(())
    }
}
