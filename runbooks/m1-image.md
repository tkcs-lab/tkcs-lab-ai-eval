# M1.6 verification image on Docker containerd

## Immutable inputs and output

The [builder](../suites/m1/image/build.py) starts from scratch (empty
rootfs, no parent image). Its only inputs beyond the builder are the eight
linux/amd64 Debian trixie packages in the [SHA-256 inventory](../suites/m1/image/packages.sha256).
Each filename pins the version. The inventory was checked against Debian
13.8 main on amd64 using the Debian archive keyring and sqv.

| Object | SHA-256 |
|---|---|
| trixie InRelease dated 21 November 2026 | `bfacad4ca61899ce20d4a0d439f29339f66541561b67506364efb88e27dee870` |
| main/binary-amd64/Packages.xz | `be3d7d96a040eda0505c1808cccc67f183bbc05dff0842c50f88e6c396557412` |
| Uncompressed filesystem layer | `788baac70855b2b9ba07fa300323a33642e8fe80f0ef71e6b4e831e13781301f` |
| Docker configuration (classic store ID) | `3baf7abbaa75aa718cca0f1035e78067afe05879b8d1e18584085bf07abe531d` |
| Docker schema 2 manifest (required worker ID) | `840418284d5dde92b35457f92559294cb9dc4e05b13667a80d0121fceac74e99` |
| Untagged Docker load archive | `498737cf28ce97c56dbf2a03398146547f84bd9bc47a0129bfef13316012e258` |

The M1.5 archive is unchanged. Its manifest.json lists the configuration
and layer filenames. It contains neither an OCI index nor a compressed
layer. No digest for either is applicable. The single raw tar blob and
filesystem DiffID coincide. See the [derivation and contract](../reports/m1-6.md).
Check both private handover hashes there before opening either file.
Treat the bundled signature log as supporting evidence only.

The layer contains Debian CPython 3.13.5, selected standard library
sources (including ctypes, JSON, socket, signal, pathlib and importlib),
_ctypes and resource extensions, glibc 2.41 loader, libc and libm,
libffi 8, libseccomp 2.6.0, libexpat and zlib. The builder lists every
module family and library. It copies regular bytes only with fixed modes,
zero timestamps, root ownership and sorted paths. No package scripts,
shell, package manager, Git, OpenCode, Node, compiler, host environment,
bootstrap, checks, solutions or grading code enter the layer. The only
configured environment entry is PATH=/usr/bin. This restricted runtime
supports these synthetic checks only. The supervisor still uses 3.12/3.14.
Keep upstream licenses, source availability and security updates under
review before any distribution. This procedure authorizes no publication.

## Separate approval for assembly

Use a clean reviewed checkout and an isolated staging machine with
CPython 3.12, dpkg-deb, curl, tar and sha256sum. No Docker or sudo needed.
Review package provenance independently against the signed Debian index
or an authenticated retained copy. Verify the InRelease signature with
`sqv --keyring /usr/share/keyrings/debian-archive-keyring.gpg --cleartext --output Release InRelease`,
check the two metadata digests above and compare Filename and SHA256
for each entry. Retain the verified packages and metadata privately.
If Debian rotates the pool use verified cached bytes. Stop on any mismatch
or missing input. Never float the versions to make a build succeed.

```bash
set -euo pipefail
umask 077
test "$(git rev-parse HEAD)" = "${REVIEWED_HEAD:?set trusted revision}"
test -z "$(git status --porcelain)"
STAGE=$(mktemp -d "${PRIVATE_STAGE:?external staging directory}/image.XXXXXXXX")
mkdir "$STAGE/deb"
while read -r hash path; do
  file="$STAGE/deb/${path##*/}"
  curl -fsSL "https://deb.debian.org/debian/$path" -o "$file"
  printf '%s  %s\n' "$hash" "$file" | sha256sum --check -
done <suites/m1/image/packages.sha256
python3 -B suites/m1/image/build.py "$STAGE/deb" "$STAGE/worker.tar"
python3 -B suites/m1/image/build.py "$STAGE/deb" "$STAGE/rebuild.tar"
cmp "$STAGE/worker.tar" "$STAGE/rebuild.tar"
tar -xOf "$STAGE/worker.tar" layer.tar | tar -tvf -
python3 -B suites/m1/image/identity.py "$STAGE/worker.tar" "$STAGE/manifest.v2.json"
test "$(wc -c <"$STAGE/manifest.v2.json")" -eq 423
printf '%s  %s\n' 840418284d5dde92b35457f92559294cb9dc4e05b13667a80d0121fceac74e99 "$STAGE/manifest.v2.json" | sha256sum --check -
sha256sum "$STAGE/worker.tar"
```

Compare all four outputs to the table and review the complete file list.
Any change requires a new reviewed pin, including the isolated cleanup
source and its digest, preflight, tests and provenance. Transfer the exact
archive through approved private storage with independently authenticated
digests. Keep it outside Git and the bounded evidence mount.

## Existing Dell import first

After review and separate authorization for read-only inspection, retain
the failed provisioning transcript, before/after inventories, original
archive and inspection privately. The config lookup failed after one
untagged import. No worker container was created or run. Leave that
object in place. Do not tag, remove, prune or reload it. Require an idle
dedicated daemon with exclusive access. From the clean reviewed checkout
check the full immutable references and review the private inventory.

```bash
set -euo pipefail
umask 077
WORKER=sha256:840418284d5dde92b35457f92559294cb9dc4e05b13667a80d0121fceac74e99
AGENT=sha256:5f7468a88c9a598e736b6d4283a04d350a241020a28be416637c79811dfac08b
/usr/bin/sudo -v
trap '/usr/bin/sudo -k' EXIT
engine=(/usr/bin/sudo -n /usr/bin/docker --host=unix:///var/run/docker.sock)
"${engine[@]}" image ls -a --no-trunc --digests
for id in "$WORKER" "$AGENT"; do
  "${engine[@]}" image inspect "$id" |
    python3 -B -c 'import sys; sys.path.insert(0,"suites/m1"); import m1, host_m1; host_m1.inspect_image(sys.stdin.read(), sys.argv[1])' "$id"
done
/usr/bin/sudo -k
```

If both pass and the inventory reconciles, reuse the existing object.
Stop on any error or ambiguity. A failed lookup grants no load authority.
Never select by recency, inventory difference, tag, configuration or DiffID.

## Fresh provisioning only

Only on an independently confirmed absent worker, with separate approval,
verify free space, trusted private file ownership and the idle local daemon.
Record the inventory first. After independent Debian verification and
archive reconstruction above, load once from the verified private path.

```bash
set -euo pipefail
umask 077
printf '%s  %s\n' 498737cf28ce97c56dbf2a03398146547f84bd9bc47a0129bfef13316012e258 "${IMAGE_ARCHIVE:?absolute trusted archive}" | sha256sum --check -
/usr/bin/sudo -v
trap '/usr/bin/sudo -k' EXIT
/usr/bin/sudo -n /usr/bin/docker --host=unix:///var/run/docker.sock image load <"$IMAGE_ARCHIVE"
/usr/bin/sudo -k
```

Repeat the read-only inspection. Require exactly one new untagged worker
and no other changes. On mismatch preserve all evidence and stop for
review. Never change Docker configuration, install dependencies, alter
OpenCode or attempt automatic cleanup. Follow [mandatory preflight](m1.md)
under separate authority. Inspection gives no permission to create or
execute a container, probe dependencies or start qualification.
