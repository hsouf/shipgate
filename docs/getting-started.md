# Getting started

> Pre-alpha. Every gittuf step below has been run against gittuf v0.18 with
> software keys. It has not yet been run end to end with hardware keys and a
> real cluster, so keep the webhook in audit mode.

You need: two or more people with a FIDO2 security key (e.g. YubiKey 5) and
OpenSSH 8.2+, [gittuf](https://gittuf.dev) v0.18 on their machines, and a repo
on any git host.

## 1. Install

Download a release binary from
[GitHub releases](https://github.com/hsouf/shipgate/releases), or:

```sh
go install github.com/hsouf/shipgate/cmd/shipgate@latest
```

Releases carry Sigstore build provenance. Check one with
`gh attestation verify <file> --repo hsouf/shipgate`.

## 2. Enroll (each person)

```sh
shipgate enroll --comment you@example.com   # touch + PIN; try --dry-run first
```

This creates `~/.ssh/id_ed25519_sk_shipgate` (PIN required on every signature)
and makes git sign every commit with it. Share the `.pub` file with your team.

## 3. Turn the gate on for a repo (`shipgate init`)

No single person can do this alone. With three people, two of them needed to
change the policy later:

```sh
# alice, in a clone of the repo, with everyone's .pub files at hand
shipgate init propose \
  --person alice=keys/alice.pub --person bob=keys/bob.pub --person carol=keys/carol.pub \
  --root-threshold 2 --approvals 2

# bob (and carol, if --root-threshold 3): review what's printed, then
shipgate init sign

# alice, once enough people signed
shipgate init apply
```

`propose` stages a gittuf root of trust (everyone listed is a root holder) and
the rule "every change to `main` needs 2 distinct people". `sign` co-signs it
and approves `main`'s current state as the starting point. `apply` activates
the policy, runs `gittuf verify-ref`, and pushes.

## 4. Day to day

```sh
# author
git commit                                         # touch + PIN
git push origin feature-x
gittuf rsl record feature-x --remote-name origin   # touch + PIN

# reviewer, after reading the PR
shipgate approve feature-x

# author or reviewer
shipgate merge feature-x
```

Keep using pull requests for review and discussion. Don't merge with the
forge's button: those merges are not signed by an enrolled key, so they are
not deployable.

## 5. Build with provenance (GitHub Actions)

Build release images on GitHub-hosted runners from pushes to `main` (or tags),
and attest them:

```yaml
permissions: { contents: read, packages: write, id-token: write, attestations: write }
steps:
  # ... build and push the image, e.g. docker/build-push-action (id: build)
  - uses: actions/attest-build-provenance@<sha> # v4
    with:
      subject-name: ghcr.io/acme/app
      subject-digest: ${{ steps.build.outputs.digest }}
      push-to-registry: true
```

Check an image by hand:

```sh
shipgate verify --repo github.com/acme/app --image ghcr.io/acme/app@sha256:...
```

The build workflow must build the commit it runs on (don't check out another
ref from an input), and `pull_request_target` builds are never accepted.

## 6. Install the admission webhook (audit mode)

Needs [cert-manager](https://cert-manager.io) in the cluster.

```sh
helm install shipgate oci://ghcr.io/hsouf/charts/shipgate \
  --namespace shipgate-system --create-namespace \
  --set 'repos[0]=github.com/acme/app'
```

Private repos or registries: create secrets and set
`credentials.gitSecret` (a `.git-credentials` key) and
`credentials.registrySecret` (a `kubernetes.io/dockerconfigjson` secret).

In audit mode every pod is admitted; would-deny decisions are logged as JSON
and shown as warnings to `kubectl`. Watch them for a couple of weeks, fix the
deploy paths they reveal, then set `enforce=true`.

## Not a CD system? Use the commit check

```sh
shipgate verify --repo github.com/acme/app --commit <full sha>
```

exits non-zero unless the commit was merged into `main` with
`shipgate approve` + `shipgate merge`. Use it as a gate in any pipeline.
