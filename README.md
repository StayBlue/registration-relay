# Registration Relay

A re-implementation of the original Beeper [Registration Relay](https://github.com/beeper/registration-relay), but in Zig.

## Build

Requires Zig 0.16. `zig build` produces `zig-out/bin/registration_relay`. Build with `-Ddebug-log` for debug-level logging.

## Usage

Run with environment variables:

- `REGISTRATION_RELAY_SECRET` (required) — 32-byte secret as base64, used to derive and verify per-provider secrets on reconnect. Generate with `openssl rand -base64 32`.
- `REGISTRATION_RELAY_LISTEN` (default `:8000`) — host:port to bind.

## License

This project is licensed under the [MIT License](LICENSE). You are free to use this project as you see fit so long as you comply with the license's terms.
