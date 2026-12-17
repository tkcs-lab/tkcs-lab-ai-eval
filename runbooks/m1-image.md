# M1.5 verification image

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
| Docker configuration (worker image ID) | `3baf7abbaa75aa718cca0f1035e78067afe05879b8d1e18584085bf07abe531d` |
| Untagged Docker load archive | `498737cf28ce97c56dbf2a03398146547f84bd9bc47a0129bfef13316012e258` |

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
sha256sum "$STAGE/worker.tar"
```

Compare all three outputs to the table and review the complete file list.
Any change requires a new reviewed pin, including the isolated cleanup
source and its digest, preflight, tests and provenance. Transfer the exact
archive through approved private storage with independently authenticated
digests. Keep it outside Git and the bounded evidence mount.

## Separate approval for target loading

Only after a distinct provisioning decision, on the idle target, verify
space, local daemon, archive provenance and path ownership privately.
Confirm neither the approved image nor an unrelated tag will be replaced.
Skip load if the exact image already exists. The following loads only the
untagged archive and starts nothing. Never install a host library or
modify the existing OpenCode image. No evaluation command provisions images.

```bash
set -euo pipefail
umask 077
printf '%s  %s\n' 498737cf28ce97c56dbf2a03398146547f84bd9bc47a0129bfef13316012e258 "${IMAGE_ARCHIVE:?absolute trusted archive}" | sha256sum --check -
/usr/bin/sudo -v
/usr/bin/sudo -n /usr/bin/docker --host=unix:///var/run/docker.sock image load <"$IMAGE_ARCHIVE"
WORKER=sha256:3baf7abbaa75aa718cca0f1035e78067afe05879b8d1e18584085bf07abe531d
AGENT=sha256:5f7468a88c9a598e736b6d4283a04d350a241020a28be416637c79811dfac08b
for id in "$WORKER" "$AGENT"; do
  actual=$(/usr/bin/sudo -n /usr/bin/docker --host=unix:///var/run/docker.sock image inspect --format '{{.Id}} {{.Os}}/{{.Architecture}}' "$id")
  test "$actual" = "$id linux/amd64"
done
/usr/bin/sudo -k
```

Require the [preflight](m1.md) to check the layer and metadata before
any execution. A successful inspect cannot establish loader compatibility
or enforcement. Stop for separate synthetic dependency probe authorization.
