# MySQL startup and parse-state prerequisites

With engine safety enabled (default, `AXIS_MYSQL_ENGINE_SAFETY=on`), configure both `AXIS_MYSQL_INTROSPECTION_USER` and `AXIS_MYSQL_INTROSPECTION_PASSWORD` before launching `axis-mysql-tap`. The binary validates them before opening the listener. A missing/blank user or missing/empty password produces:

```
MySQL engine safety is on: AXIS_MYSQL_INTROSPECTION_USER and AXIS_MYSQL_INTROSPECTION_PASSWORD are required; refusing to start
```

Upgrade: deployments relying only on forwarded client credentials must provision the dedicated introspection account and securely supply these variables before restarting. This startup requirement already exists at the base revision; the new parse-state gate additionally reads `@@GLOBAL.sql_mode` and `@@GLOBAL.init_connect` with that account. Unreachable introspection, unprovable state, parse-affecting modes or nonempty init_connect fail the session closed. Do not treat configured credentials as proof of safe server state.

The probe uses a separate connection; exact same-session state verification is deferred. ASCII is intentionally outside the supported charset allowlist. Executable-comment mysqldump SET sql_mode statements remain blocked, as at the base revision; restores using that form are unsupported through this relay. The existing explicit engine-safety opt-out also disables the startup parse-state probe and is not a remedy for missing production credentials.
