# ETVaultGuard API

The server side of [ETVaultGuard](https://github.com/awesomeshot5051/ETVaultGuard): a Spring Boot service that handles
sign-in, accounts and access control over HTTPS, backed by MariaDB. The desktop client never connects to the database;
it talks only to this API.

Current version: **3.2.0**. See [CHANGELOG.md](CHANGELOG.md) and [ROADMAP.md](ROADMAP.md).

## Important: this is a full refactoring

Version 2.0.0 replaces the previous server completely. The old server no longer exists, and its protocol, database
layout and authentication were not carried over. **Old client versions will not work against this server**, and this
server
cannot be used by them. Use ETVaultGuard 10.0 or later.

## Design

- The password never reaches the server. The client derives a key with Argon2id and HKDF and sends only that. The server
  stores an Argon2id hash of the key.
- Every failed sign-in looks the same (unknown user, wrong key, disabled, pending or locked account), costs the same
  time,
  and is rate limited per address and globally. Accounts lock after repeated failures.
- Sessions are opaque random tokens stored only as hashes, with an idle and an absolute lifetime.
- Authorization is attribute based: permissions are attributes, sets of them are templates, and policies decide actions.
  The server checks the policy on every request.
- HTTPS is mandatory. The server refuses to start without a certificate and never falls back to plain HTTP.
- There is no generic query endpoint. Every operation is a typed endpoint.

The full protocol, including key derivation test vectors, is in [docs/API.md](docs/API.md).

## Requirements

- Java 25
- MariaDB 10.7 or newer (the schema uses the native `uuid` type); tested on MariaDB 12
- Docker, for the integration tests only

## Build and test

```bash
./gradlew bootJar     # build/libs/etvaultguard-api.jar
./gradlew test        # unit tests, and integration tests when Docker is running
```

## Run

The jar has four modes:

| Command                                                      | Effect                              |
|--------------------------------------------------------------|-------------------------------------|
| `java -jar etvaultguard-api.jar`                             | Start the HTTPS service             |
| `java -jar etvaultguard-api.jar migrate`                     | Apply database migrations and exit  |
| `java -jar etvaultguard-api.jar create-superadmin`           | Create the one SuperAdmin and exit  |
| `java -jar etvaultguard-api.jar create-user --username=NAME` | Emergency account creation and exit |
| `java -jar etvaultguard-api.jar reset-mfa --username=NAME`   | Remove an account's second factors  |

Configuration lives outside the repository in `server.yaml`; start
from [docs/server.example.yaml](docs/server.example.yaml).
Secrets, certificates and keys are never committed.

## Documentation

| File                                             | Content                                     |
|--------------------------------------------------|---------------------------------------------|
| [docs/API.md](docs/API.md)                       | Protocol reference                          |
| [docs/DEPLOY.md](docs/DEPLOY.md)                 | Installing and operating the server         |
| [docs/DATABASE_SETUP.md](docs/DATABASE_SETUP.md) | Database, accounts and migrations           |
| [docs/DEV.md](docs/DEV.md)                       | Running the server on a development machine |
| [docs/TESTING.md](docs/TESTING.md)               | The test suite                              |
| [SECURITY.md](SECURITY.md)                       | Reporting a vulnerability                   |

## License

ETVaultGuard API is source-available under the [PolyForm Noncommercial License 1.0.0](LICENSE.md). You may use it,
modify it
and submit pull requests. You may not sell it or sell access to it, or use it commercially. Copies and derived works
must
keep the copyright notice and the license (see the "Notices" section of the license), which is how credit is kept.
This is not an OSI open-source license.
