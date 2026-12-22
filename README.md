# tegrad

Tegra Agent: a headless service that installs and runs Minecraft servers on a Linux machine and is managed remotely from the Tegra apps.

> Status: early development. Nothing here is ready for production use.

## Development

Requires [Bun](https://bun.sh) 1.3 or newer.

```bash
bun install
bun run dev        # run with watch mode
bun run build      # compile a single binary to dist/tegrad
bun run lint
bun run typecheck
bun run test
```

## Configuration

`config.json` in the state dir is optional. Production needs none. For local development it can override the endpoints:

```json
{
  "api_url": "http://localhost:3000",
  "relay_url": "ws://localhost:3200"
}
```

- `api_url` (default `https://api.tegramc.com`): signed HTTP requests.
- `relay_url` (default `wss://relay.tegramc.com`): the agent WebSocket.

`http://` and `ws://` are accepted only for localhost with `TEGRAD_ALLOW_INSECURE=1`. These overrides are for local development only.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

[AGPL-3.0-only](LICENSE) with the additional terms in [NOTICE](NOTICE). The names and logos are covered by [TRADEMARK.md](TRADEMARK.md).
