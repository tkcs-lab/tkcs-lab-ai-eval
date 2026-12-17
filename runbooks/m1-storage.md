# M1 bounded evidence filesystem

**The Dell image is already provisioned and mounted. Do not repeat provisioning.** These are manual host operations outside the evaluation runner.
Do not proceed without explicit provisioning approval. Use an idle dedicated
physical host and a trusted private terminal. Do not install tools, change
root mount options, partition, edit fstab, change kernel or daemon settings,
or grant new privileges. No Docker or tracer controls in this procedure.

## 1. Review the existing storage

Use a non-root operator shell. Review command availability and topology
privately. Stop on any failed or ambiguous check. Require an ext4 root with
ample free space **after** committing 16 GiB, with normal journal and
metadata growth to spare. The implementation accepts a physical disk or
partition or a fully linear LVM LV directly above such devices. Require
exclusive, fully provisioned local media. Rule out thin storage, snapshots,
remote or virtual backing and discard jobs including scheduled fstrim of
the loop for the whole session. The kernel topology check cannot prove the
provisioning of hardware behind a controller. Never trim this loop.

```bash
set -euo pipefail
umask 077
export LC_ALL=C
test "$(id -u)" -ne 0
IMAGE=/var/lib/m1-evidence/disk.ext4
MP=/mnt/m1-evidence
findmnt -T /var/lib -o TARGET,SOURCE,FSTYPE,OPTIONS
df -B1 / /var/lib
lsblk -o NAME,TYPE,SIZE,FSTYPE,MOUNTPOINTS
sudo -n lvs -a -o lv_name,lv_attr,segtype,lv_size,pool_lv,origin,devices
for t in dd losetup mkfs.ext4 mount umount filefrag dmsetup findmnt stat; do command -v "$t"; done
```

Record root device and reviewed ownership privately. Require root-owned,
non-writable-by-others physical ancestors. Both final directories must be
new. The exclusive creation checks below must succeed. Never reuse an
existing file or format a device by guessing its loop number.

## 2. Provision once, only after approval

The file is zero-written in full and flushed. No truncate, sparse copy,
fallocate-only reservation or thin allocation. Never repeat this block
to recover an interrupted run. Retain the file for review on failure.

```bash
sudo -n mkdir -m 0700 /var/lib/m1-evidence
sudo -n mkdir -m 0755 "$MP"
sudo -n dd if=/dev/zero of="$IMAGE" bs=1048576 count=16384 conv=excl,fsync status=progress
sudo -n chmod 0600 "$IMAGE"
sudo -n chmod 0755 /var/lib/m1-evidence
test "$(stat -c %s "$IMAGE")" = 17179869184
test "$(stat -c %b "$IMAGE")" -ge 33554432
sudo -n filefrag -v -b4096 "$IMAGE"
```

Require the full allocation checks in section 3. Review the exact new path and
inode. Format **only this new regular file**. Disable discard during format
so mkfs cannot punch holes. Never run mkfs on a retained image.

```bash
sudo -n mkfs.ext4 -b 4096 -m 1 -E nodiscard,lazy_itable_init=0,lazy_journal_init=0 "$IMAGE"
LOOP=$(sudo -n losetup --find --show --nooverlap "$IMAGE")
sudo -n losetup --list --associated "$IMAGE"
```

Require one fresh, writable mapping at offset zero, no size limit, exactly
16 GiB. Record its name and backing inode. Confirm the empty unmounted
mountpoint. Mount manually for this session only.

```bash
sudo -n mount -t ext4 -o rw,nodev,nosuid,noexec,nodiscard "$LOOP" "$MP"
findmnt --mountpoint "$MP" -o TARGET,SOURCE,FSTYPE,OPTIONS
test "$(stat -c %d "$MP")" != "$(stat -c %d /)"
export EVIDENCE="$MP/private"
sudo -n mkdir -m 0700 "$EVIDENCE"
sudo -n chown "$(id -u):$(id -g)" "$EVIDENCE"
```

## 3. Verify independently before use

```bash
findmnt --mountpoint "$MP" -o TARGET,SOURCE,FSTYPE,OPTIONS
sudo -n losetup --list --associated "$IMAGE" --output NAME,BACK-FILE,BACK-INO,BACK-MAJ:MIN,MAJ:MIN,OFFSET,SIZELIMIT,RO
stat -c '%n %u %a %i %s %b %d' "$IMAGE" "$MP" "$EVIDENCE" /
sudo -n filefrag -v -b4096 "$IMAGE"
df -B1 "$EVIDENCE" /
python3 -B suites/m1/m1.py preflight "$EVIDENCE"
```

On the verified ext4 backing filesystem, [FIEMAP_EXTENT_UNWRITTEN](https://docs.kernel.org/filesystems/fiemap.html)
means physically allocated, uninitialized storage. It can appear after formatting
and mounting. Do not rewrite or reformat the image to clear this flag.

Read the numbered records in order from zero. Require continuous logical
coverage from 0 through 4,194,303, positive physical block addresses and
disjoint physical ranges. Both inclusive ranges must match the printed
positive length. Physical runs may be fragmented. The summary count can
differ from the record count. Neither that count nor allocated bytes alone
prove coverage. Allow blank flags or `unwritten` before the final record,
which must end in `last,eof` or `last,unwritten,eof`. Stop on holes, delayed
allocation, unknown locations, sharing, other flags or malformed mappings.
See the [M1.4 validation report](../reports/m1-4.md).

Match the recorded identity. Require a single mount of the entire filesystem
without nested mounts, a root-owned 0600 single-link image on root ext4,
a root-owned mount root and operator-owned 0700 private directory. Require
15–16 GiB formatted capacity and at least 10 GiB usable initially. The
read-only verifier also checks kernel device numbers, sectors, inode, full
allocation, and linear target coverage with restricted dmsetup output.
Keep only M1 evidence here. No concurrent users, mount changes or aliases.
On any mismatch, stop and retain the evidence. See [Dell procedure](m1.md)
for independent approval and the first isolated bundle.

## 4. Unmount and detach separately

Only after all processes, working directories, temporary mounts, Docker
resources and archive writers have been reconciled. Preserve partial
evidence. Recover the exact variables from private records if needed.
Compare both queries to the recorded mount, loop and inode before unmounting.

```bash
findmnt --mountpoint "$MP" -o TARGET,SOURCE,FSTYPE,OPTIONS
sudo -n losetup --list --associated "$IMAGE"
test "$(findmnt -n -o SOURCE --mountpoint "$MP")" = "$LOOP"
sudo -n umount "$MP"
sudo -n losetup --list --associated "$IMAGE"
```

If and only if the **same** unused mapping remains, detach manually.
Never detach a reused number. Do not force or lazy-unmount. Confirm the
mapping disappears, including any deferred kernel cleanup.

```bash
sudo -n losetup --detach "$LOOP"
sudo -n losetup --list --associated "$IMAGE"
```

## 5. Destructive cleanup requires separate retention clearance

Keep the unmounted image until private transfer, digest verification,
independent review and retention approval cover all evidence including
partials. Unlinking destroys the local copy. It does not securely erase
the underlying medium. Review the literal path and recorded inode again.
Require a successful empty association listing and an unmounted empty
directory. Never remove recursively or use wildcards.

```bash
ASSOCIATED=$(sudo -n losetup -j /var/lib/m1-evidence/disk.ext4)
test -z "$ASSOCIATED"
test "$(stat -c %i /var/lib/m1-evidence/disk.ext4)" = "${RECORDED_INODE:?set verified inode}"
sudo -n rmdir /mnt/m1-evidence
sudo -n unlink /var/lib/m1-evidence/disk.ext4
sudo -n rmdir /var/lib/m1-evidence
```
