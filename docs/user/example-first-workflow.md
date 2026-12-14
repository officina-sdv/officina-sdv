<!--
SPDX-FileCopyrightText: 2026 The Officina SDV Authors
SPDX-License-Identifier: Apache-2.0
-->

# Example: your first image on the lab

This walk-through takes a small S-CORE application from its source repository into the lab's
registry, signs it, checks its scan result and signature, and runs it from the lab's registry.
It takes about 20 minutes. The workload is the public sample application
[score-acc-example](https://github.com/officina-sdv/score-acc-example), a minimal S-CORE
application.

You need:

- a platform account with the role `officina-integrator` (or `officina-admin`), which may push to
  the registry project `officina-integration`; see [Platform roles](../reference/roles.md);
- on your machine: `git`, `podman` and `cosign`, and the lab CA certificate trusted by them
  (your administrator gives you `lab-ca-chain.crt`);
- a cosign key pair of your team, `cosign.key` and `cosign.pub`, in your working directory.

Every example uses the lab's DNS zone in place of `<zone>`.

## 1. Sign in to the registry

Open `https://harbor.<zone>`, choose **Login via OIDC provider** and sign in with your platform
account. In **User Profile** (top right), copy your **CLI secret** and keep it in a variable of
your shell, `HARBOR_CLI_SECRET`. Then log in from the command line:

```sh
printf '%s' "$HARBOR_CLI_SECRET" | podman login --username "<harbor username>" --password-stdin harbor.<zone>
```

You should see `Login Succeeded!`.

## 2. Get the application and build its image

```sh
git clone https://github.com/officina-sdv/score-acc-example.git
```

```sh
cd score-acc-example
```

Build the image as the repository's README describes; for an image built from the container
file at the repository root:

```sh
podman build -t harbor.<zone>/officina-integration/score-acc-example:0.1.0 .
```

## 3. Push it to the lab's registry

```sh
podman push --digestfile "$TMPDIR/score-acc-example.digest" harbor.<zone>/officina-integration/score-acc-example:0.1.0
```

The registry stores the image in `officina-integration` and scans it. The file
`$TMPDIR/score-acc-example.digest` holds the image digest, `sha256:` followed by 64 hexadecimal
characters. Sign and pull the image by this digest, never by its tag:

```sh
export IMAGE=harbor.<zone>/officina-integration/score-acc-example@$(cat "$TMPDIR/score-acc-example.digest")
```

## 4. Sign it and check the signature

The lab signs offline, with the key only: it uses no certificate authority, transparency log or
timestamp service, as the platform does for its own images. Tell cosign so with a signing
configuration that names none of them; write it once into your working directory:

```sh
printf '%s\n' '{"mediaType": "application/vnd.dev.sigstore.signingconfig.v0.2+json", "caUrls": [], "oidcUrls": [], "rekorTlogUrls": [], "tsaUrls": [], "rekorTlogConfig": {"selector": "ANY"}, "tsaConfig": {"selector": "ANY"}}' > cosign-signing-config.json
```

Then sign the image by its digest, and verify the signature with your public key:

```sh
cosign sign --yes --key cosign.key --signing-config cosign-signing-config.json "$IMAGE"
```

```sh
cosign verify --key cosign.pub --insecure-ignore-tlog=true "$IMAGE"
```

These commands are for cosign 3.1, the version the lab is built with. `cosign sign` asks for
your key's password and prints `Pushing signature to: harbor.<zone>/officina-integration/score-acc-example`.
`cosign verify` warns that it skips the transparency log, which the lab does not use, lists the
checks it made and prints the verified signature as JSON. A key that did not sign the image is
refused with `no matching attestations`. In Harbor, open **Projects**, `officina-integration`,
`score-acc-example`: the artifact shows a signature and, once its scan finished, its
vulnerability summary. Images with critical findings are refused by the cluster.

## 5. Run it from the lab's registry

Pull the signed image back by its digest and start it:

```sh
podman pull "$IMAGE"
```

```sh
podman run --rm "$IMAGE"
```

You see the application's start-up messages. Stop it with `Ctrl+C`.

## What you did

You published an image to the lab's integration project with your own identity, signed it with
your team's key, checked its signature and scan result in the registry, and ran it by digest.
