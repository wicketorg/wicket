<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/wicket-lockup-light.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/wicket-lockup-ink.svg">
    <img alt="Wicket" src="docs/assets/wicket-lockup-ink.svg" width="222">
  </picture>
</h1>

Wicket is a self-hosted, decentralized 1-on-1 and group chat application with passkey login, out-of-band contact linking, hybrid post-quantum peer authentication (`mldsa65-ed25519-v1`), and an installable React 19 PWA embedded in a single static Go binary.

There is no central directory or discovery mechanism. Participants exchange single-use invite links out of band to connect their personal servers, then form federated full-mesh groups and send in-app direct message requests to group-only members.

## Quick start

Requirements: Go 1.27+, Node.js 26+, and Rust with `wasm-pack` and `wasm-bindgen-cli` 0.2.130 (`wasm32-unknown-unknown` target) to build from source (see [Develop Wicket](docs/how-to/develop.md)).

```sh
make build
./bin/wicket keygen > kek.key
chmod 600 kek.key
WICKET_KEY_ENCRYPTION_KEY_FILE=./kek.key ./bin/wicket serve --data-dir ./data --domain chat.example.com
```

Wicket prints a one-time setup token. Open `https://chat.example.com`, paste the token, register a passkey, and save your Recovery Kit. For Docker Compose and Fly.io deployments, see [Deploy Wicket](docs/how-to/deploy.md).

## Documentation

- Tutorial: [Your first chat](docs/tutorials/first-chat.md) - run two servers locally and chat between them.
- How-to guides: [Deploy](docs/how-to/deploy.md) (binary, Docker, Fly.io), [Link a contact](docs/how-to/link-contact.md), [Use group chat](docs/how-to/group-chat.md), [Manage passkeys](docs/how-to/manage-passkeys.md), [Recover access](docs/how-to/recover-access.md), [Develop Wicket](docs/how-to/develop.md).
- Reference: [Command line and configuration](docs/reference/configuration.md), [Lifetimes and limits](docs/reference/lifetimes.md).
- Explanation: [How Wicket works](docs/explanation/how-wicket-works.md).

See [docs/README.md](docs/README.md) for the full index.

## License

Copyright 2026 Relevatist Inc. and contributors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
