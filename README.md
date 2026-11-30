# Sotto Access

An open-source companion service for requesting and reviewing access to [Sotto](https://github.com/getsotto/sotto) environments. Sotto Access will own requests and review history. Sotto owns identity, organisation membership, and environment grants.

The project is in early development. Spring Boot 4.2.0 serves a Thymeleaf browser shell and a health endpoint. Flyway migrates the Access schema on startup.

## Run locally

Use JDK 25 and Docker with Compose. The Maven Wrapper downloads and verifies Maven 3.9.16 on first use. On macOS and Linux, install `unzip` so the wrapper can extract the pinned ZIP archive.

```sh
./mvnw verify
docker compose up --wait postgres
export SPRING_DATASOURCE_URL=jdbc:postgresql://127.0.0.1:55432/sotto_access
export SPRING_DATASOURCE_USERNAME=sotto_access
export SPRING_DATASOURCE_PASSWORD=local-access
./mvnw spring-boot:run
```

On Windows, use `.\mvnw.cmd` in place of `./mvnw` and PowerShell's `$env:NAME = 'value'` syntax for the variables. Open [the local application](http://localhost:8080/) or check its health from another terminal.

```sh
curl --fail http://localhost:8080/actuator/health
```

The Compose service uses development credentials and keeps its database in a named volume. Use `docker compose stop postgres` to stop it and retain the data.

The build produces an executable Spring Boot JAR. Run it with `java -jar target/sotto-access-0.1.0-SNAPSHOT.jar` and the same datasource variables.

See [the contribution guide](CONTRIBUTING.md) for test conventions and [database setup](docs/database.md) for a separate Access role and database on an existing PostgreSQL server.

## Sotto protocol gate

The opt-in protocol gate runs Spring Security and two Java signing implementations through the pinned Sotto server and Caddy. It uses disposable PostgreSQL, mock sign-in and temporary keys. [Run the protocol gate](docs/protocol-gate.md)

## Connect a self-hosted Sotto issuer

Give Access its own HTTPS host. In Sotto, register that host's exact
`/login/oauth2/code/sotto` callback, the client ID and the public half of a
P-256 deployment key. Mount the PKCS#8 private PEM and matching public PEM
read-only in Access. Sotto keeps its separate issuer signing key.
[Configure the Sotto issuer](https://github.com/getsotto/sotto/blob/1cce26194223f004f3fec5441ef3bf1669cee1eb/deploy/ACCESS-ISSUER.md)

```sh
export ACCESS_SOTTO_ENABLED=true
export ACCESS_SOTTO_ISSUER=https://sotto.example.org/integrations/access/oidc
export ACCESS_SOTTO_CALLBACK=https://access.example.org/login/oauth2/code/sotto
export ACCESS_SOTTO_CLIENTID=sotto-access
export ACCESS_SOTTO_PRIVATEKEY=/run/keys/deployment.pem
export ACCESS_SOTTO_PUBLICKEY=/run/keys/deployment.pub.pem
```

Terminate TLS at a trusted proxy that preserves the external host and scheme.
When the proxy connects to Spring over HTTP, configure Spring's forwarded header
support (for example `SERVER_FORWARDHEADERSSTRATEGY=framework`), overwrite
incoming forwarding headers at the proxy and restrict backend access to that
proxy. The callback must match the configured public URL. The loopback gate
uses an HTTPS callback on 127.0.0.1 with a separate Sotto cookie host.

Choose **Sign in with Sotto** on the Access home page. Access starts an OIDC
code exchange with S256 PKCE and authenticates to the pinned issuer with an
ES256 client assertion. Its host-only session cookie identifies the validated
issuer and user ID. Use the sign out form to end the Access session.

Opening a request link while signed out starts sign-in for its local path. To start sign-in explicitly, send the browser to `/oauth2/authorization/sotto` with a
URL-encoded `returnTo` of `/` or `/requests/{lowercase-uuid}`. The destination
is bound to that browser's sign-in attempt. Request detail pages and their
membership checks arrive with the request workflow. The public shell and health
endpoint also work with sign-in disabled.

## Licence

Sotto Access is licensed under the [Apache License 2.0](LICENSE).
