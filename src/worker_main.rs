// SPDX-License-Identifier: MIT
use enzimos_platform::{Error, Result, json};
#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    let result: Result<()> = async {
        let args = std::env::args().skip(1).collect::<Vec<_>>();
        match args.as_slice() {
            [mode, id] if mode == "serve" => enzimos_updates::worker_supervisor::serve(id).await,
            [mode, id, paths @ ..] if mode == "launch" && paths.len() == 5 => {
                let result = enzimos_updates::worker_client::launch(id, paths).await?;
                use std::io::Write;
                let mut output = std::io::stdout().lock();
                output.write_all(&json::canonical(&result)?)?;
                output.write_all(b"\n")?;
                output.flush()?;
                Ok(())
            }
            _ => Err(Error(
                "native worker requires serve ID or launch ID and five descriptors".into(),
            )),
        }
    }
    .await;
    if let Err(error) = result {
        eprintln!("{error}");
        std::process::exit(2);
    }
}
