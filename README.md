# docker-ideco

A Linux container for the official Ideco Client. The image targets native
`linux/amd64`. It runs IdecoService in the foreground under Tini. Other
containers in the same network namespace can use the routes established by
the client.

## Install the client at startup

On startup the entrypoint downloads the vendor's v24 Linux installer over
HTTPS and verifies its pinned SHA-256 before extracting the bundle. A vendor
change to that file requires updating the pin. To use the installer supplied
by your gateway, mount it read-only and set both `IDECO_INSTALLER` and
`IDECO_INSTALLER_SHA256`. Obtain the expected hash from a trusted source.

Run the vendor CLI help on an amd64 machine:

```sh
docker run --rm ghcr.io/hd-deman/docker-ideco:main client --help
```

## Connect

The default `service` mode starts the official service and optionally loads
the JSON profile at `IDECO_PROFILE`. For automatic password and TOTP entry,
use `auto` with the English UI of **24.0.1147.0** and the matching installer.
Provide a single password profile containing the gateway and login, with
autoselect enabled, autoconnect disabled and password saving disabled.

Prepare a private directory containing the gateway-supplied installer,
profile JSON, password and authenticator URI. Set its path in `IDECO_FILES`
and the verified package hash in `INSTALLER_SHA256`.

```sh
docker run -d --name ideco --device /dev/net/tun --cap-add NET_ADMIN \
  --mount "type=bind,src=$IDECO_FILES,dst=/config,readonly" \
  -e IDECO_INSTALLER=/config/IdecoClient-install.sh \
  -e IDECO_INSTALLER_SHA256="$INSTALLER_SHA256" \
  -e IDECO_PROFILE=/config/profile.json \
  -e IDECO_PASSWORD_FILE=/config/password \
  -e IDECO_TOTP_FILE=/config/totp-uri \
  ghcr.io/hd-deman/docker-ideco:main auto
```

For a private CA, also mount its PEM certificate and set `IDECO_CA_FILE` to
the path inside the container. Use secret volumes for the password and
TOTP URI in Kubernetes. The TOTP file contains the authenticator's full
`otpauth://totp/...` URI. A short-lived numeric code expires and cannot be
used as the secret for the next startup.

Check the connection state locally:

```sh
docker exec ideco ideco-client --info
```

Auto mode uses an Xvfb display, checks the expected login dialogs, submits
credentials once, and fails startup if the gateway requires another
challenge. IDECO controls the tunnel transport, addresses and routes. In
Kubernetes, configure the application's readiness probe to check the client
state and a resource reachable through the VPN.

## Publishing

Pushes to `main` and `v*.*.*` tags build and publish an OCI image in GHCR.
Pull requests build and smoke-test the image. Published digests are signed
with Cosign using GitHub Actions OIDC. The vendor installer is fetched at
runtime or supplied as a mount. Build contexts contain only the Dockerfile
and the two launcher files.
