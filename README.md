# aih

Tunnel SSH, local web services and file transfers over encrypted HTTP.
[aih.dev](https://aih.dev/) has installation instructions and interactive examples.

This is an MIT-licensed snapshot of the Rust CLI and gateway from AIHerd
6.0.14 with browser links for exposed services. The [relay](https://github.com/aiherd-dev/aih-relay) has its own
repository.

## Build on Linux

Use rustup, a C toolchain, CMake, pkg-config and Perl for the native dependencies.
Cargo reads the Rust version from `rust-toolchain.toml`.

```sh
cargo build --locked
./target/debug/aih --version
./target/debug/aih --help
```

Keep `aih` and `aih-fdkeeper` together if you move them. To run the CLI and
relay boundary tests, use the following command.

```sh
cargo test --locked -p aih --bin aih --test relay_boundary
```

## Connect two devices

On the host, run `aih serve` and leave it running. In another host terminal,
run `aih login` and then `aih join`. Keep the pairing link private.

On the laptop, run `aih conn add - --name studio`. Paste the host's full link,
press Enter and then Ctrl+D. Verify the device and type the laptop's code at
the host's waiting prompt. Run `aih ssh studio` on the laptop to connect.
SSH requires the OpenSSH client.

To use your own relay, follow the
[private relay walkthrough](https://aih.dev/#relay). Use the same
`genesis.json` on both devices. For example, start the host with
`aih serve --swarm ./genesis.json`.

## Share a local app

With the host signed in and running, use `aih expose create http://localhost:3000`.
Send the full HTTPS link privately to a trusted teammate. It allows writes to
every endpoint. They can open it in a browser or use `aih expose connect LINK`
to listen locally on port 8080. Use `--native` on creation for older recipients.
Links expire after 24 hours by default. Use `aih expose list` and
`aih expose revoke ID` to stop access earlier.

The browser needs a public HTTPS relay and service workers. For WebSockets
use the local listener. The [aih.dev guide](https://github.com/aiherd-dev/aih.dev)
has its own source repository.

## Scope

The `remote` crate contains the CLI and gateway. The other workspace crates
provide the authentication client, relay discovery, HTTP transport, platform
integration, terminal utilities and file descriptor keeper. The build includes
the signed public relay list, a signed release notice for tests and a systemd
unit for the gateway.

This source build targets Linux. The snapshot retains platform-specific Rust
code, but omits the native macOS and Windows helpers needed to build for those
systems. It also omits desktop and mobile apps, the browser UI, authentication
server, binary updater and packaging tools. Commands that need the separate `aih-tty`
dashboard or `aih-rdpauth` helper require the corresponding packaged binaries.

## License

The source in this repository is available under the [MIT License](LICENSE).
