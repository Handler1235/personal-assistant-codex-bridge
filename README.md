# Personal Assistant Codex Bridge

Experimental source archive of a local bridge between a personal-assistant connector and a Codex App Server. The project is retired. The original Dot did **not pass end-to-end business acceptance**. Its original connector returned a read-only Host status successfully. The archive is not production-ready.

The Host, session controller, request recovery rules, path authorization, Windows startup logic, diagnostics, tests, and notification experiments are included as source. Installation-specific names, paths, identities and digest pins have been replaced with fixtures. The protected startup sources describe the original design. They do not provide a deployable binding.

- [Architecture and modules](docs/ARCHITECTURE.md)
- [Research decisions, acceptance and known failures](docs/RESEARCH_AND_LIMITATIONS.md)
- [Configuration example](examples/host-settings.json)
- [Tests](docs/TESTING.md)
- [Source checksums](SOURCE_MANIFEST.sha256)
- [License](LICENSE) and [dependency notices](THIRD_PARTY_NOTICES.md)

The repository distributes first-party source only. Native tunnel clients, Codex executables, runtime packages, deployment configuration, credentials, and user data are excluded.
