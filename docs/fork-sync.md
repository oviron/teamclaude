# Syncing the fork

Use a tagged [KarpelesLab release](https://github.com/KarpelesLab/teamclaude/releases)
as the base. Fetch and inspect the release tag from the upstream remote,
then start a fresh branch without tracking upstream.

```sh
git fetch upstream tag <release-tag>
git switch --no-track -c <release-branch> <release-tag>
```

Port the fork changes in separate commits, in this order.

1. The managed account codec, explicit sign-in target, shared config lock
   and account route types.
2. Inference-only egress, including client identity profiles and transport
   checks.
3. The staged admission controller and durable journal.
4. Integration with inference, quota probes and status, plus acceptance tests
   and documentation.

Inventory the new tree by reading the call sites. Find every outbound HTTP
send, credential read and write, raw TCP connection, CONNECT and Upgrade
handler, and background or child-process network task. Check which credential,
route and payload each one can use. Cover the main listener and TLS
termination, CLI operations, timers, retry paths and outside integrations.
Follow the actual send and credential paths, since a release may add an
entry point or move a check without retaining the old symbol names.

Read a previous-release config and state with the new build. Exercise
legacy egress, managed sign-in and import, restart-only policy changes, and
journal restore at the send boundary. Run two real config writers against a
temporary file and confirm each preserves the other's changes. Run the
end-to-end mocks for request filtering, route changes, quota admission, and
managed credentials, including the cases that expect zero outbound calls.

Install the development tools and run the checks on a host that can
bind local sockets.

```sh
npm install --no-package-lock
npm test
npm run lint
npm run typecheck
npm run typecheck:strict -- --base <release-tag>
```

Compare strict diagnostics per file against the release. Once the checks pass,
publish the release branch to the fork's `origin` remote.

```sh
git push -u origin <release-branch>
```
