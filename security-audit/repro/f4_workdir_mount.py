"""F4: helper.py mounts a local checkout at a wrong, literal path when the
project's Dockerfile uses `WORKDIR ${SRC}/...` (or $WORK, $GOPATH)."""
import os as _os
ROOT = _os.path.abspath(_os.path.join(_os.path.dirname(__file__), '..', '..'))
import sys, tempfile
from unittest import mock
sys.path.insert(0, ROOT + '/infra')
import helper, common_utils

project = sys.argv[1] if len(sys.argv) > 1 else 'apache-poi'
captured = []
with tempfile.TemporaryDirectory() as src, \
     mock.patch.object(common_utils, 'build_image_impl', return_value=True), \
     mock.patch.object(helper, 'docker_run', side_effect=lambda a, **k: captured.append(a) or True):
  sys.argv = ['helper.py', 'build_fuzzers', project, src]
  helper.main()
  for args in captured:
    mounts = [args[i + 1] for i, a in enumerate(args) if a == '-v']
    print([m for m in mounts if m.startswith(src)])
