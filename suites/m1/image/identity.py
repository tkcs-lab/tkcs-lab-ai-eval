"""Reconstruct the single Docker schema 2 manifest offline from authenticated bytes."""
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile

ARCHIVE = 'sha256:498737cf28ce97c56dbf2a03398146547f84bd9bc47a0129bfef13316012e258'
CONFIG = 'sha256:3baf7abbaa75aa718cca0f1035e78067afe05879b8d1e18584085bf07abe531d'
DIFF = 'sha256:788baac70855b2b9ba07fa300323a33642e8fe80f0ef71e6b4e831e13781301f'
MEDIA = 'application/vnd.docker.distribution.manifest.v2+json'


def digest(data):
    return 'sha256:' + hashlib.sha256(data).hexdigest()


def manifest(config, layer):
    if (digest(config) != CONFIG or digest(layer) != DIFF
            or json.loads(config)['rootfs'] != {'type': 'layers', 'diff_ids': [DIFF]}):
        raise ValueError('worker configuration or filesystem drift')
    return encode_manifest(len(config), len(layer))


def encode_manifest(config_size, layer_size):
    # Field order, compact separators and absence of a terminal newline matter.
    obj = dict(schemaVersion=2, mediaType=MEDIA,
               config=dict(mediaType='application/vnd.docker.container.image.v1+json',
                           digest=CONFIG, size=config_size),
               layers=[dict(mediaType='application/vnd.docker.image.rootfs.diff.tar',
                            digest=DIFF, size=layer_size)])
    return json.dumps(obj, separators=(',', ':')).encode()


def reconstruct(data):
    if digest(data) != ARCHIVE:
        raise ValueError('worker archive drift')
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:') as tar:
        entry, = json.load(tar.extractfile('manifest.json'))
        name = CONFIG.removeprefix('sha256:') + '.json'
        if entry != dict(Config=name, RepoTags=[], Layers=['layer.tar']):
            raise ValueError('unexpected load manifest')
        return manifest(tar.extractfile(name).read(), tar.extractfile('layer.tar').read())


if __name__ == '__main__':
    _, archive, output = sys.argv
    data = reconstruct(Path(archive).read_bytes())
    with open(output, 'xb') as stream:
        stream.write(data)
    print('manifest', digest(data), 'bytes', len(data))
