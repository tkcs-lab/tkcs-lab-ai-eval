# Reproducing Local-B-1

This is a preservation and restoration guide, not authorization for another
evaluation. The owner completed the comparison on 2026-12-17. See the
[closeout](../reports/local-B-1-closeout-2026-12-17.md) and
[active operator runbook](local.md). The historical M1 infrastructure is
not required.

## Three levels of reproduction

| Level | Requirements | What it establishes |
|---|---|---|
| Offline | Git checkout, CPython 3.12, Bash, GNU sha256sum, local loopback | Fixture, scoring and runner controls; no live inference |
| Live regression | The above plus compatible Linux/Docker, the exact local OpenCode image, Bifrost, Ollama, pinned model profiles, trusted networking and temporary credentials | Repeat the public Task B procedure; model outputs and timings can differ |
| Historical environment restoration | Retained exact artifacts and build/configuration provenance, matching versions and host/runtime configuration | Restores as much of the original environment as the artifacts permit; not proof of identical results |

Use the [offline procedure](offline.md) for ordinary repository checks. The
executed evaluation revision was
`d077a5d9caf6cba44e66a1a713b79bc8bcf1d06d`. Use a reviewed checkout
including the current runbook for operations, record its revision, and
verify the runner, fixtures and grader against that executed revision.
Do not reset a working personal checkout with uncommitted changes.
The recorded M/H counts are 160/335; the target bands are measured
initial prompt tokens, not record counts. See the contract for incomplete
telemetry and out-of-band treatment.

## External prerequisites and restoration order

1. Linux: local Docker Engine with internal bridge isolated gateway mode,
   recursive bind control and standard isolation; Bash, Git, Python 3.12,
   findmnt, sudo for bounded tmpfs and an SSH client. The evaluated host
   used Docker via a temporary sudo wrapper (see local.md). Keep a non-root
   runner; do not make Docker world-writable or grant new group membership
   solely for this test.
2. Restore the exact OpenCode image as described below. Restore the trusted
   Bifrost 2.9.1 installation and its Ollama provider; the repository does
   not provision the ordinary personal stack or contain its private DB.
3. Restore native Ollama 0.40.22 on Studio using the owner's platform
   runbook and service configuration; restore the models and verify their
   identities. The actual service was a Homebrew binary supervised by a
   user LaunchAgent, not the desktop app.
4. Verify trusted LAN/SSH connectivity, no competing inference, effective
   gateway policy and resource limits. Create a fresh evaluation-only key,
   internal network and bounded scratch according to local.md. Do not copy
   personal credentials into the test agent.
5. Run the smoke and deadline controls, then only the owner-approved cases.
   Retain private results and remove the temporary resources.

## Exact OpenCode image

OpenCode 2.5.1 ran in local image ID
`sha256:5f7468a88c9a598e736b6d4283a04d350a241020a28be416637c79811dfac08b`.
This is a Docker image ID, not a registry manifest reference. The runner
requires it and uses `--pull=never`. The repository does not establish a
rebuild recipe for this exact image. A Dockerfile alone would not ensure
the same image ID. Prefer retaining the existing trusted image in an
access-controlled external backup, after checking privately that it contains
no baked credentials or personal data. These are optional preservation
commands; the archive has not been confirmed to exist.

On the original Linux host (Bash; replace the backup location if needed):

```bash
(
  set -euo pipefail
  umask 077
  IMAGE=sha256:5f7468a88c9a598e736b6d4283a04d350a241020a28be416637c79811dfac08b
  BACKUP=$(mktemp -d "$HOME/local-b-1-image.XXXXXXXX")
  test "$(sudo docker image inspect "$IMAGE" --format '{{.Id}}')" = "$IMAGE"
  sudo docker image save "$IMAGE" | gzip > "$BACKUP/opencode-image.tar.gz"
  cd "$BACKUP"
  sha256sum opencode-image.tar.gz > SHA256SUMS
  sha256sum -c SHA256SUMS
  printf 'Private image archive: %s\n' "$BACKUP"
)
```

Copy the archive and checksum to trusted external storage, not Git.
On a compatible replacement host, from the private backup directory:

```bash
(
  set -euo pipefail
  sha256sum -c SHA256SUMS
  gzip -dc opencode-image.tar.gz | sudo docker image load
  IMAGE=sha256:5f7468a88c9a598e736b6d4283a04d350a241020a28be416637c79811dfac08b
  test "$(sudo docker image inspect "$IMAGE" --format '{{.Id}}')" = "$IMAGE"
)
```

Run the image/version and credential/provenance checks in local.md before
inference. Docker save/load restoration is proposed, not tested here.
A missing/mismatched image blocks the frozen live procedure. A different
image is a new, explicitly identified comparison, not a silent substitute.
Retain the original Dockerfile and pinned dependency/build records privately
as useful fallback provenance. The private Bifrost image and deployment
configuration can be backed up similarly; do not publish personal state.

## Model artifacts and configuration

| Tag | Manifest digest (SHA-256) | Quantization |
|---|---|---|
| qwen3.8:eval64k | d8e86c06dd75962a2119a900e4fa0acb476e551220106c94577525eaa70a7833 | Q4_K_M |
| qwen3.8:eval-q8-64k | b5d24ec467e23f1fc1203c86f05274092b5742a2920a079ceeee8bce13c15192 | Q8_0 |

The existing 32K Q4 profile is useful for subsequent development but not a
substitute for the frozen 64K comparison. Model tags alone are not immutable.
On Studio, retain a private record of the service plist, actual model-store
location (including any OLLAMA_MODELS override), full API tag identities,
model definitions/templates and parameters. For example, with the actual
LAN endpoint exported as OLLAMA_HOST, use the installed binary:

```bash
(
  set -e
  umask 077
  BACKUP=$(mktemp -d "$HOME/local-b-1-model-config.XXXXXXXX")
  cp -p "$HOME/Library/LaunchAgents/name.tkcs.ollama.plist" "$BACKUP/"
  OLLAMA=/opt/homebrew/bin/ollama
  "$OLLAMA" --version > "$BACKUP/version.txt"
  "$OLLAMA" list > "$BACKUP/models.txt"
  for tag in qwen3.8:eval64k qwen3.8:eval-q8-64k; do
    "$OLLAMA" show "$tag" --modelfile > "$BACKUP/${tag##*:}.Modelfile"
    "$OLLAMA" show "$tag" --parameters > "$BACKUP/${tag##*:}.parameters"
  done
  printf 'Private model configuration: %s\n' "$BACKUP"
)
```

Inspect these files privately before sharing anything; a generated Modelfile
can reference a local blob path and is not a portable weight backup.
Preserve the complete required manifests and referenced blobs in the
actual model store with no inference/pulls/writes in progress; restore to
the correct location with service stopped, correct ownership and compatible
Ollama version. Use the owner's existing backup/restore procedure and
verify full tag digests, quantizations and num_ctx before running. Do not
overwrite a live model store. Exact original portable model creation
recipes and tested external artifact restoration are not established in
this repository. If the required artifacts are unavailable, recreating a
similar model is a different experiment.

Observed Studio service settings: LAN-only bind to the configured address
(port 11434), parallelism 1, maximum loaded models 1, default context
65536, flash attention 1, KV cache q8_0, keepalive 5m. Check effective
local-only/cloud policy separately. Confirm actual allocation and context
via /api/ps during inference. Avoid launching a second app instance.

## Gateway settings and access

The retained earlier evaluation settings record lists Bifrost 2.9.1,
request timeout 1200 s, stream idle timeout 600 s, retries 0, Ollama-only,
fallback/cache/rewrites/MCP disabled. These are recorded intended values,
not a verified full effective Local-B-1 configuration or a pre-evaluation
backup. Sampling, auxiliary requests, effective timeout/retry behavior,
routing and gateway main-request usage were not fully independently
cross-checked. Configure and verify the current effective policy in the
UI; do not apply the old record as a restoration snapshot. See local.md
for the exact key scope and negative probes. A cloud provider absent from
the gateway is not proof of a virtual-key denial for a configured cloud
provider. Do not allow unintended egress or use real cloud credentials for
the test.

## Private evidence and closeout

Retain the original output directory (including aborted runs), revision,
prompt, snapshots, redacted profile, events, stderr, result JSON, token
observations, freeze counts, Studio samples and available gateway
measurements. Keep private captures outside the checkout. Use a private
archive and checksums, verify the archive contents and copy to trusted
external storage; do not treat a checksum as proof that all expected
measurements exist. No raw evidence, actual LAN IPs, credentials or private
gateway exports in Git.

The owner confirmed checksum-verified local raw retention, historical
archive retention, revocation of evaluation keys, removal of temporary
Docker network/tmpfs/wrapper/keepalive, old M1 evidence unmount and loop
detach, and preservation of personal containers and volumes. The Studio
was running with no loaded models and zero swap. External backup of all
artifacts and full clean-host restoration have not been independently
verified. Do not repeat inference merely to fill the telemetry gaps.
