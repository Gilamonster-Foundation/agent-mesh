# Changelog

## [0.8.4] — 2026-12-30

### Fixed

- On Windows, `RevocationGuard` can now acquire the exclusive lock it needs
  to check the revocation log. It opens the `.seen.lock` file for both
  reading and appending ([#199]).

[0.8.4]: https://github.com/Gilamonster-Foundation/agent-mesh/releases/tag/v0.8.4
[#199]: https://github.com/Gilamonster-Foundation/agent-mesh/pull/199
