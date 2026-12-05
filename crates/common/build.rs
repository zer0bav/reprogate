// Generates reprogate.v1 types and gRPC stubs from proto/ (the contract).
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = "../../proto";
    let protos = [
        "reprogate/v1/report.proto",
        "reprogate/v1/signal.proto",
        "reprogate/v1/agent.proto",
        "reprogate/v1/triage.proto",
        "reprogate/v1/services.proto",
    ];
    let files: Vec<String> = protos.iter().map(|p| format!("{root}/{p}")).collect();
    for f in &files {
        println!("cargo:rerun-if-changed={f}");
    }
    tonic_prost_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_protos(&files, &[root.to_string()])?;
    Ok(())
}
