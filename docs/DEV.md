# Running the API on a development machine

The development setup uses the same code and the same `application.yaml` as production. Only the file locations differ,
selected by two environment variables:

- `VAULT_CONFIG_DIR`: the directory that holds `server.yaml` (default `/etc/etvaultguard`)
- `VAULT_TLS_DIR`: the directory that holds the API's own `fullchain.pem` and `privkey.pem`

Use a database you can afford to write to. Create-user and every login write rows. Do not point a development instance at
a production database unless you have decided to, and never run `migrate` from a development machine against production.

## Run from the IDE

The shared run configuration in `.run/` is not published. Create a Spring Boot run configuration for
`net.englandtechnologies.vaultapi.VaultApiApplication` (or run `./gradlew bootRun`) and set the two variables above, for example
to `~/.config/etvaultguard-dev` and `~/.config/etvaultguard-dev/tls`.

To run a command mode such as `create-user`, add program arguments, for example
`create-user --username=dev --template=admin`. The console must accept hidden input, so running the jar in a terminal is
easier.

## Files

- `server.yaml` in the configuration directory, started from `docs/server.dev.example.yaml`.
- `tls/fullchain.pem` and `tls/privkey.pem`: a self-signed certificate for `localhost` is enough. Replace the two files to
  use a real one.
- If the database account authenticates with a client certificate, the MariaDB driver only reads keystores. Pack the PEM
  pair into a PKCS12 file with a random keystore password (it only protects the local file) and point `keyStore` and
  `keyStorePassword` in the JDBC URL at it:
  `openssl pkcs12 -export -inkey client-key.pem -in client-cert.pem -certfile ca-cert.pem -out client-dev.p12`

## Check

`curl -k https://localhost:8443/v1/health` returns `{"status":"ONLINE"}`.
