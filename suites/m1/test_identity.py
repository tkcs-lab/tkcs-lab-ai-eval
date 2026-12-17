"""M1.6 offline worker identity controls."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import m1
import cleanup_m1 as cleanup
import cleanup_supervisor as helper
import host_m1 as host
from image import identity
import worker_m1 as worker

PIN = 'sha256:840418284d5dde92b35457f92559294cb9dc4e05b13667a80d0121fceac74e99'


def descriptor():
    return dict(digest=PIN, size=423, mediaType='application/vnd.docker.distribution.manifest.v2+json')


class Identity(unittest.TestCase):
    def test_exact_manifest(self):
        data = identity.encode_manifest(286, 14141440)
        self.assertEqual(len(data), 423)
        self.assertEqual(identity.digest(data), PIN)
        self.assertEqual(helper.WORKER_IMAGE, PIN)
        self.assertEqual(m1.IMAGES, dict(agent=helper.IMAGE, worker=PIN))
        self.assertNotEqual(identity.digest(identity.encode_manifest(286, 14141441)), PIN)

    def test_altered_archive_and_content(self):
        with self.assertRaisesRegex(ValueError, 'archive drift'):
            identity.reconstruct(b'altered')
        with self.assertRaisesRegex(ValueError, 'configuration'):
            identity.manifest(b'altered', b'layer')
        with patch.object(identity, 'CONFIG', identity.digest(b'config')):
            with self.assertRaisesRegex(ValueError, 'filesystem'):
                identity.manifest(b'config', b'altered')

    def test_preflight_descriptor(self):
        image = dict(Id=PIN, Architecture='amd64', Os='linux', Descriptor=descriptor(),
                     RootFS=dict(Layers=[identity.DIFF]), RepoTags=[], RepoDigests=[],
                     Config=dict(User='10001:10001', Env=['PATH=/usr/bin'], Entrypoint=['/usr/bin/python3.13']))
        host.inspect_image(json.dumps([image]), PIN)
        for change in (dict(Descriptor=None), dict(RepoTags=['worker:latest']), dict(RepoDigests=['other']),
                       dict(Descriptor=dict(descriptor(), digest=identity.CONFIG)),
                       dict(Descriptor=dict(descriptor(), size=424)),
                       dict(Descriptor=dict(descriptor(), mediaType='application/vnd.oci.image.index.v1+json'))):
            with self.subTest(change), self.assertRaises(ValueError):
                host.inspect_image(json.dumps([dict(image, **change)]), PIN)
        for wrong in (identity.CONFIG, identity.DIFF, identity.ARCHIVE, 'worker:latest'):
            with self.assertRaises(ValueError):
                host.inspect_image(json.dumps([dict(image, Id=wrong)]), wrong)

    def test_container_roles(self):
        from test_m1 import inspect
        for wrong in (identity.CONFIG, m1.IMAGE, identity.DIFF, 'worker:latest'):
            info = inspect()
            for change in (dict(Image=wrong), dict(Config=dict(info['Config'], Image=wrong)),
                           dict(ImageManifestDescriptor=dict(descriptor(), digest=wrong)),
                           dict(ImageManifestDescriptor=None)):
                altered = dict(info, **change)
                self.assertFalse(cleanup.worker_identity(altered))
                with self.assertRaises(ValueError):
                    worker.validate_inspect(altered, '/input')

    def test_replay_rejects_role_swap_and_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'case').write_text('dependency')
            record = dict(case='dependency', id=root.name, files=m1.inventory(root),
                          profile=m1.profile(), scoring=False)
            for images in [dict(agent=PIN, worker=m1.IMAGE), dict(agent=m1.IMAGE, worker=identity.CONFIG)]:
                (root / 'manifest').write_text(json.dumps(dict(record, images=images)))
                with self.assertRaisesRegex(ValueError, 'profile drift'):
                    m1.replay(root)

    def test_privileged_ownership(self):
        identifier = '1' * 64
        name = 'm1-' + 'a' * 32 + '-public'
        with (patch.object(helper, 'inventory', return_value=[identifier]),
              patch.object(helper, 'docker') as docker):
            docker.return_value = [f'{identifier} /{name} token {PIN}']
            self.assertEqual(helper.identify((False, name), 'token'), identifier)
            self.assertNotIn('{{.Config.Image}}', docker.call_args.args[3])
            for actual in (m1.IMAGE, identity.CONFIG, identity.DIFF):
                docker.return_value = [f'{identifier} /{name} token {actual}']
                with self.assertRaises(ValueError):
                    helper.identify((False, name), 'token')


if __name__ == '__main__':
    unittest.main()
