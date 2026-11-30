# Sotto protocol gate

The gate exercises Sotto sign-in and signed deployment requests over the self-hosted Caddy routes. The Maven profile starts a Spring Boot test application on loopback and runs against the Rust fixture from Sotto. The default build packages the service and exercises the backend transport, browser shell and database integration. CI also compiles the gate profile.

## Run locally

Use JDK 25, Git, Rust, Python 3, Docker, OpenSSL 3 or later and a Caddy binary built with Sotto's rate limit module. To build the matching Caddy version, install Go and run the following.

```sh
go run github.com/caddyserver/xcaddy/cmd/xcaddy@v0.4.7 build v2.11.9 \
  --with github.com/mholt/caddy-ratelimit@v0.1.0 --output /tmp/sotto-fixture-caddy
```

Check out the pinned Rust revision, then run the gate from the Access checkout.

```sh
git clone https://github.com/getsotto/sotto.git /tmp/sotto-protocol-gate
git -C /tmp/sotto-protocol-gate checkout --detach eb9a874ed16f046f1ac31e74bd1af9e5003a3f5a
scripts/run-protocol-gate /tmp/sotto-protocol-gate /tmp/sotto-fixture-caddy
```

The runner builds the fixture with the checked-in Cargo lockfile and fetches PostgreSQL 16.16 by its multi-platform digest `sha256:07abc3f43c9395b0bdbbab36bc25ddb0e8d83cd4fcafb5fb7d6abe14ff156dd8`. It registers a temporary loopback callback and creates a JVM trust store from Caddy's fixture certificate. The Rust runner creates the database, mock identity and signing keys. The two runners remove the fixture processes, database container and temporary files when the run finishes or is cancelled. [Sotto fixture image option](https://github.com/getsotto/sotto/pull/916)

## Observed protocol

| Exchange | Verified behaviour |
| --- | --- |
| Sign-in | Spring Security 7.2.0 on Spring Boot 4.2.0 completes Authorization Code Flow with S256 PKCE. The emitted `private_key_jwt` uses ES256 with the discovery issuer as its sole audience. Spring defaults to the token endpoint audience, so the gate sets the issuer explicitly. The Access browser session returns the issuer and Sotto user ID observed at `/auth/me`. |
| Deployment proof | Authlete HTTP Message Signatures 1.8 and the JDK 25 P1363 ECDSA reference both pass the same wire tests. Both use `ecdsa-p256-sha256` and the fixture deployment key. |
| Covered components | The POST signs `@method`, `@target-uri` and `content-digest` in that order. The digest is SHA-256 over the exact bytes sent. The GET signs `@method` and `@target-uri` and sends an empty body. |
| Proxy | The client signs the external HTTPS authority, path and query. Caddy uses Sotto's OAuth route matcher and forwards the original path and query. The fixture reconstructs the target from its configured external origin and the original path and query. The signed status query succeeds. A request signed for a different host still fails when it supplies that host in forwarding headers. |
| Retry | The client signs proofs for 60 seconds with a fresh nonce and the registered key ID. The fixture rejects expired and repeated proofs. A fresh proof for the same attempt returns the same connection ID. The signed status lookup returns that receipt. |

Authlete is the Java signing candidate for the production slices. It constructs and serialises the signature base and fields, and delegates ES256 to Nimbus JOSE + JWT. The gate pins Nimbus 10.9.1, matching Spring Security, and resolves Authlete's structured fields dependency at 0.4. The JDK comparison serialises the fixed fixture profile directly and signs it with `SHA256withECDSAinP1363Format`. [Authlete HTTP Message Signatures](https://github.com/authlete/http-message-signatures) · [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html) · [RFC 9530](https://www.rfc-editor.org/rfc/rfc9530.html)

The test transport explicitly sends `localhost` as its TLS server name because the pinned Caddy fixture selects its certificate by that name. Java verifies the hostname and certificate against the temporary trust store. Spring uses that transport for discovery, token exchange and key retrieval.

## Verification

The original Java gate at `44bbefe8e8298779b8ee7dffbeabe48003d047a4` ran from a fresh Access checkout with OpenJDK 25.0.3, disposable PostgreSQL 16.16 and Caddy 2.11.9 against Sotto `a373d372c6119fafe779c899af29b8a9eaed3da5`. Spring sign-in and both signing implementations passed. Removing the audience override or excluding the digest from a POST signature individually failed the corresponding Java test. The restored gate passed again.

With the pinned image, the standalone Rust and Caddy check passed. A forced Spring callback port collision triggered a retry and all three Java tests passed on the second attempt. The runner retries up to twice when Spring reports that the registered callback port is already in use.

Run the Rust check on its own from the pinned Sotto checkout after the Java gate builds the fixture.

```sh
scripts/access-protocol-fixture --server target/debug/sotto-server \
  --caddy /tmp/sotto-fixture-caddy \
  --postgres-image postgres@sha256:07abc3f43c9395b0bdbbab36bc25ddb0e8d83cd4fcafb5fb7d6abe14ff156dd8 --check
```

## Verify the application against the production issuer

Use the revision in `contracts/sotto/revision` in a clean Sotto checkout. The
runner compares the vendored OpenAPI fixture with the canonical file at that
commit before starting PostgreSQL, Caddy and the production issuer. This mode
enables mock GitHub sign-in in Sotto. Access runs its application security
configuration and uses the generated deployment key and an HTTPS callback on 127.0.0.1.
The runner creates a temporary certificate for the callback. The sign-in test uses a cookie jar to
exercise host isolation and secure cookie delivery over TLS.

```sh
git -C /tmp/sotto-protocol-gate checkout --detach "$(cat contracts/sotto/revision)"
scripts/run-protocol-gate --application /tmp/sotto-protocol-gate /tmp/sotto-fixture-caddy
```

The application gate checks the identity shown in Access, the session change
on login, host isolation and a local return to a request. It also exercises
rejected callbacks and token verification against the production issuer's JWKS.
The original fixture mode above remains the wire comparison for signed POSTs,
bodyless GETs, replay handling and retries. Its Authlete cases use the signer
shipped in the Access application. Both modes use the operator's configured
TLS trust and disable HTTP redirects for backend requests.

### Organisation connections

Run the connections gate with the same Sotto revision and Caddy binary as the
application gate.

```sh
scripts/run-protocol-gate --connections /path/to/pinned/sotto /path/to/caddy
```

The gate registers the production setup callback on the fixture server and runs
Access with a separate disposable PostgreSQL database. Two mock owners create
organisations through the Sotto API. The gate exercises browser setup and CSRF,
an interrupted credential rotation, restart after a lost local confirmation
commit, disconnect while Access is offline, and reconnect. The ordinary Maven
build also checks encryption, key recovery, outages and durable retries.

### Environment catalogue

```sh
scripts/run-protocol-gate --catalogue /path/to/pinned/sotto /path/to/caddy
```

The catalogue gate runs Access with PostgreSQL and the registered Sotto issuer.
It creates environments in two organisations, publishes an explicit label,
opens a shared link through sign in and changes the publisher’s role and
membership while their session remains open. The final checks withhold labels
when Sotto rejects the organisation credential.

The same gate exercises request intake. It submits from the published page,
rechecks eligibility after the only other reviewer loses their role, and opens
a private request link through a fresh Sotto sign in. It verifies that losing
the reviewer role removes access to another member’s request, including when
the viewer owns another organisation.

The reviewer flow also posts an old review form after demotion and removal,
then signs a newly appointed admin into the original link. This admin can
decide without holding the environment key. The gate follows approval through
the Sotto grant handoff, requester withdrawal and a new request that is declined.

The unpublication flow checks the pending and approved counts, a manager losing
their role after viewing the preview, and private request histories after
closure. It reads the creator’s Sotto grant before and after confirmation and
replays an old confirmation against a newly published environment.

The reconciliation flow closes every Access client, stops the service, then
issues two direct grants and removes a member in Sotto. After restarting
against the same database, Access detects the disconnect and keeps all five
request histories. Once reconnected, its scheduler records four observations.
The test opens the original links and submits a fresh request after rejoining.

In one local run with the default one minute interval, the worker checked
three due requests in 145 ms and the fourth in 236 ms. All four outcomes
were visible 60.3 seconds after reconnect. Each successful check reads
connection status and then scoped grant status, giving eight Sotto reads for
the four observations. The earlier declined request needed no check. These
figures cover two environments in one organisation on a local fixture.

### Permanent organisation deletion

```sh
scripts/run-protocol-gate --purge /path/to/pinned/sotto /path/to/caddy
```

This gate connects two organisations, stages rotations and stores a request
with a private reason for each. An owner disconnects one organisation before
Access stops, then requests deletion through Sotto. The gate advances the
recovery deadline in the disposable Sotto database and waits for Sotto’s
deletion worker to finish.

On restart, the scheduled Access check uses the signed status route, finds
the final receipt and removes the disconnected organisation’s records. The
gate checks all five Access tables and the surviving organisation’s private
reason and membership. It also verifies that the status route withholds a
third organisation that never connected.

### Backup restore

```sh
scripts/run-protocol-gate --restore /path/to/pinned/sotto /path/to/caddy
```

The rehearsal takes a custom format PostgreSQL dump containing three organisations. Sotto then completes a deletion. Access imports the archive into a fresh database using the documented restore script and the restricted schema owner. The first process purges the deleted organisation, defers one that lacks a prior link and stops while the survivor is still guarded.

After a restart the survivor loses all 257 expired requests and keeps its recent reason. Sotto rejects the credential rotated since the dump. An owner rotation restores member access. The third organisation keeps its expired history and its staged attempt until Sotto can confirm its first connection. A later check releases it and applies expiry. Starting the recovered service with a different keyring also denies access to a surviving connection.
