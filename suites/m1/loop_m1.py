"""Read-only admission of the operator-provisioned Dell evidence device."""
import os
from pathlib import Path
import re
import stat
import subprocess

from trace_m1 import need

MOUNT = Path('/mnt/m1-evidence')
BACKING = Path('/var/lib/m1-evidence/disk.ext4')
SIZE = 16 << 30


def query(*args):
    return subprocess.check_output(['sudo', '-n', *args], text=True, timeout=10,
                                   stdin=subprocess.DEVNULL, stderr=subprocess.PIPE).strip()


def number(device):
    return f'{os.major(device)}:{os.minor(device)}'


def check_extents(raw):
    # filefrag -b4096 -v. st_blocks alone can include extent tree blocks.
    next_block = 0
    last = False
    for line in raw.splitlines():
        if not re.match(r'^\s*\d+:', line):
            continue
        row = re.fullmatch(r'\s*\d+:\s*(\d+)\.\.\s*(\d+):\s*\d+\.\.\s*\d+:'
                           r'\s*(\d+):\s*(?:\d+:)?\s*(?:last,eof)?\s*', line)
        need(not last and row and int(row[1]) == next_block and int(row[2]) + 1 == next_block + int(row[3]),
             'sparse or unsupported backing extent')
        next_block = int(row[2]) + 1
        last = line.rstrip().endswith('last,eof')
    need(last and next_block * 4096 == SIZE, 'incomplete backing allocation')


def physical(device):
    path = (Path('/sys/dev/block') / device).resolve(strict=True)
    need(path.is_relative_to('/sys/devices') and not path.is_relative_to('/sys/devices/virtual')
         and not any((path / 'slaves').iterdir() if (path / 'slaves').exists() else ()),
         'unsupported backing device stack')


def check_stack(device):
    block = (Path('/sys/dev/block') / device).resolve(strict=True)
    if not re.fullmatch(r'dm-\d+', block.name):
        physical(device)
        return
    need((block / 'dm/uuid').read_text().startswith('LVM-'), 'unverified LVM device')
    # Ask only for linear targets. Missing (including thin) segments leave a gap.
    table = query('dmsetup', 'table', '--target', 'linear', '/dev/' + block.name)
    offset = 0
    for line in table.splitlines():
        start, length, target, lower, _ = line.split()
        need(int(start) == offset and target == 'linear' and re.fullmatch(r'\d+:\d+', lower),
             'require fully linear backing')
        physical(lower)
        offset += int(length)
    need(offset > 0 and offset == int((block / 'size').read_text()), 'thin or incomplete LVM mapping')


def check_mounts(raw, device, root):
    rows = [line.split() for line in raw.splitlines()]
    base, = [r for r in rows if r[4] == '/']
    need(base[2] == root != device and base[-3] == 'ext4', 'require distinct ext4 root')
    mount, = [r for r in rows if r[2] == device or r[4] == str(MOUNT)]
    need(mount[2:5] == [device, '/', str(MOUNT)] and mount[-3] == 'ext4'
         and re.fullmatch(r'/dev/loop\d+', mount[-2])
         and {'rw', 'nodev', 'nosuid', 'noexec'} <= set(mount[5].split(','))
         and 'rw' in mount[-1].split(',') and 'discard' not in mount[-1].split(',')
         and not any(r[4].startswith(str(MOUNT) + '/') for r in rows),
         'unverified, shared or nested evidence mount')
    return Path(mount[-2])


def mount_device(path):
    need(path.is_relative_to(MOUNT) and path != MOUNT, 'evidence quota or loop enforcement unverified')
    root = Path('/').stat().st_dev
    device = path.stat().st_dev
    loop = check_mounts(Path('/proc/self/mountinfo').read_text(), number(device), number(root))
    for directory in (MOUNT, *MOUNT.parents):
        meta = directory.lstat()
        need(stat.S_ISDIR(meta.st_mode) and meta.st_uid == 0 and not meta.st_mode & 0o022,
             'unsafe mount or backing ancestry')
    disk = loop.stat()
    need(stat.S_ISBLK(disk.st_mode) and disk.st_rdev == device and os.major(device) == 7
         and MOUNT.stat().st_dev == device, 'wrong loop block device')
    return loop


def backing_file():
    for directory in BACKING.parents:
        meta = directory.lstat()
        need(stat.S_ISDIR(meta.st_mode) and meta.st_uid == 0 and not meta.st_mode & 0o022,
             'unsafe backing ancestry')
    root = Path('/').stat().st_dev
    image = BACKING.lstat()
    need(stat.S_ISREG(image.st_mode) and image.st_uid == 0 and stat.S_IMODE(image.st_mode) == 0o600
         and image.st_dev == root and image.st_nlink == 1 and image.st_size == SIZE
         and image.st_blocks * 512 >= SIZE, 'unsafe or sparse backing file')
    return image


def association(loop, image):
    root, device = image.st_dev, loop.stat().st_rdev
    # Compare live kernel backing identity, including inode (detect replacement).
    fields = query('losetup', '--list', '--noheadings', '--raw', '--output',
                   'NAME,BACK-FILE,BACK-INO,BACK-MAJ:MIN,MAJ:MIN,OFFSET,SIZELIMIT,RO',
                   '--associated', str(BACKING)).split()
    need(fields == [str(loop), str(BACKING), str(image.st_ino), number(root), number(device),
                    '0', '0', '0'], 'ambiguous or mismatched loop association')


def capacity_bytes(path, required):
    device = path.stat().st_dev
    sectors = Path('/sys/dev/block') / number(device) / 'size'
    usage = os.statvfs(path)
    capacity = usage.f_blocks * usage.f_frsize
    available = usage.f_bavail * usage.f_frsize
    need(int(sectors.read_text()) * 512 == SIZE and 15 << 30 <= capacity <= SIZE
         and required <= available <= capacity and usage.f_favail > 0, 'incorrect loop capacity or headroom')
    print('Loop bytes, filesystem capacity and available', SIZE, capacity, available)
    return SIZE


def allocation():
    check_extents(query('filefrag', '-v', '-b4096', str(BACKING)))


def backing_stack():
    check_stack(number(Path('/').stat().st_dev))


def check_loop(path, required):
    loop = mount_device(path)
    image = backing_file()
    association(loop, image)
    capacity = capacity_bytes(path, required)
    backing_stack()
    allocation()
    return capacity
