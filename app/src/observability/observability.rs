use log::{debug, error};
use opentelemetry::global::{BoxedSpan, BoxedTracer};
// use log::Level;
use opentelemetry::metrics::Meter;
use opentelemetry::trace::{Event, Span, Status, TraceContextExt, Tracer};
use opentelemetry::{global, Context, KeyValue};
use opentelemetry_otlp::WithExportConfig;
use opentelemetry_sdk::metrics::{PeriodicReader, SdkMeterProvider};
use opentelemetry_sdk::trace::TracerProvider;
// use opentelemetry_sdk::logs::{BatchLogProcessor, LoggerProvider};
use opentelemetry_sdk::{runtime, trace as sdktrace, Resource};
// use opentelemetry_appender_log::OpenTelemetryLogBridge;
use opentelemetry_semantic_conventions::resource::SERVICE_NAME;

use crate::configuration::config::Configuration;

// SEE here for examples: https://github.com/open-telemetry/opentelemetry-rust/tree/main/examples

#[derive(Clone)]
pub struct Observability {
    pub meter: Meter,
    pub meter_provider: SdkMeterProvider
}

pub struct ObsSpan {
    pub tracer: BoxedTracer,
    pub span: BoxedSpan
}

pub fn init_observability(configuration: &Configuration) -> Observability {
    init_tracer_provider(configuration);
    // init_logger(configuration);
    let meter_provider = init_meter_provider(configuration);

    // get a meter from a provider (Box::leak is used to obtain a "&'static str" from a "String")
    let meter = global::meter(
        Box::leak(configuration.observability.metrics.service_name.clone().into_boxed_str())
    );

    Observability {
        meter,
        meter_provider
    }
}

// TODO: understanding when operation_name and event_name are not the same
pub fn create_span(
    configuration: &Configuration, operation_name: String, status: Status,
    span_attributes: Vec<KeyValue>, event_name: String
) -> ObsSpan {
    let tracer = global::tracer(configuration.observability.tracing.service_name.clone());
    // start a new span
    let tr = tracer.span_builder(operation_name)
        .with_status(status)
        .with_attributes(span_attributes)
        .with_events(vec![Event::with_name(event_name)]);

    let span = tr.start(&tracer);
    
    ObsSpan{
        tracer,
        span
    }
}

// TODO: understanding when to pass values to span_attributes and when to pass values to event_attributes
pub fn create_child_span(
    obs_span: &ObsSpan, status: Status, span_attributes: Vec<KeyValue>, 
    event_name: String, event_attributes: Vec<KeyValue>
) -> BoxedSpan {
    let tr = obs_span.tracer.span_builder(event_name.clone());

    let mut span = tr.start_with_context(
        &obs_span.tracer, 
        &Context::new().with_remote_span_context(obs_span.span.span_context().clone())
    );
    span.set_status(status);
    span.set_attributes(span_attributes);
    span.add_event(event_name, event_attributes);

    span
}

// fn init_logger(configuration: &Configuration) {
//     // Setup LoggerProvider with a stdout exporter
//     let exporter = opentelemetry_stdout::LogExporter::default();
//     let logger_provider = LoggerProvider::builder()
//         .with_resource(Resource::new([KeyValue::new(
//             SERVICE_NAME,
//             configuration.observability.logs.service_name.clone(),
//         )]))
//         .with_log_processor(BatchLogProcessor::builder(exporter, runtime::Tokio).build())
//         .build();

//     // Setup Log Appender for the log crate.
//     let otel_log_appender = OpenTelemetryLogBridge::new(&logger_provider);
//     log::set_boxed_logger(Box::new(otel_log_appender)).unwrap();
//     log::set_max_level(Level::Debug.to_level_filter());
// }

fn init_tracer_provider(configuration: &Configuration) {
    let tracer_provider = opentelemetry_otlp::new_pipeline()
        .tracing()
        .with_exporter(
            opentelemetry_otlp::new_exporter()
                .tonic()
                .with_endpoint(configuration.observability.tracing.endpoint.clone()), // e.g. "http://localhost:4317"
        )
        .with_trace_config(
            sdktrace::Config::default().with_resource(Resource::new(vec![KeyValue::new(
                SERVICE_NAME,
                configuration.observability.tracing.service_name.clone(), // same as the global::tracer(THIS_NAME)
            )])),
        )
        .install_batch(runtime::Tokio);

    let mut provider = TracerProvider::default();
    match tracer_provider {
        Ok(val) => {
            debug!("Observability::init_tracer_provider::successfully initialized");
            provider = val;
        },
        Err(err) => {
            error!("Observability::init_tracer_provider::error: {:#?}", err)
        },
    }

    global::set_tracer_provider(provider);
}

fn init_meter_provider(configuration: &Configuration) -> SdkMeterProvider {
    let exporter = opentelemetry_stdout::MetricsExporterBuilder::default().build();
    let reader = PeriodicReader::builder(exporter, runtime::Tokio).build();
    let provider = SdkMeterProvider::builder()
        .with_reader(reader)
        .with_resource(Resource::new([KeyValue::new(
            SERVICE_NAME,
            configuration.observability.metrics.service_name.clone(),
        )]))
        .build();
    global::set_meter_provider(provider.clone());
    provider
}