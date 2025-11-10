use actix_web::{middleware::Logger, web::Data, App, HttpServer};
use env_logger::Env;
use log::debug;
use opentelemetry::global::shutdown_tracer_provider;
use services::handler::userinfo;

mod configuration;
mod services;
mod store;
mod utils;
mod observability;

use crate::{
    configuration::config::get_configuration, 
    services::handler::{
        auth, jwks, liveness, readiness, token, well_known
    }, 
    observability::observability::init_observability
};

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    let configuration = get_configuration();
    env_logger::init_from_env(
        Env::default().default_filter_or(&configuration.log.level).default_write_style_or("always")
    );

    let port = configuration.config.port;
    let observability_port = configuration.config.observability_port;
    debug!("Listening on http://0.0.0.0:{}", port);

    let cfg_for_observability = configuration.clone();

    // Box<dyn Store> is not usable as return type cause it doesn't implement the Clone trait 
    // and it can't implement it cause implementing a trait for a trait it's not possible,
    // so it's not ok to be used inside .app_data()
    let database_conn = store::store::new(&configuration).await;
    
    let main_server = HttpServer::new(move || {
        App::new()
            .wrap(Logger::default())
            .app_data(Data::new(database_conn.clone()))
            .app_data(Data::new(configuration.clone()))
            .service(auth)
            .service(token)
            .service(userinfo)
            .service(jwks)
            .service(well_known)
    })
    .bind(("0.0.0.0", port as u16))?
    .run();

    // starting another server only for observability, to make its log not overloading
    // the main application logs
    let request_metrics = init_observability(&cfg_for_observability);
    let meter_provider = request_metrics.meter_provider.clone();

    let obs_server = HttpServer::new(move || {
        App::new()
            .app_data(Data::new(request_metrics.clone()))
            .service(liveness)
            .service(readiness)
    })
    .bind(("0.0.0.0", observability_port as u16))?
    .run();
    
    futures::future::try_join(main_server, obs_server).await?;

    shutdown_tracer_provider();
    // Metrics are exported by default every 30 seconds when using stdout exporter,
    // however shutting down the MeterProvider here instantly flushes
    // the metrics, instead of waiting for the 30 sec interval.
    let _ = meter_provider.shutdown();
    Ok(())
}
