"""Bucket exceptions by (type, innermost infra frame) and save one input each."""
import hashlib, os, sys, traceback
SEEN = {}
def record(exc, data, outdir):
  tb = traceback.extract_tb(exc.__traceback__)
  frames = [f for f in tb if '/oss-fuzz/infra/' in f.filename] or tb
  f = frames[-1]
  sig = (type(exc).__name__, os.path.basename(f.filename), f.lineno)
  if sig not in SEEN:
    SEEN[sig] = data
    os.makedirs(outdir, exist_ok=True)
    name = f'{sig[0]}-{sig[1]}-{sig[2]}-' + hashlib.sha1(data).hexdigest()[:8]
    open(os.path.join(outdir, name), 'wb').write(data)
    sys.stderr.write(f'\n[NEW BUCKET] {sig} {exc!r:.120}\n')
    sys.stderr.flush()
