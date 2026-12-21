"""Offline executable coverage for the files shipped in config/."""
import tempfile, pathlib, subprocess, sys
root=pathlib.Path(__file__).resolve().parents[1]
exe=pathlib.Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory() as d:
 p=pathlib.Path(d)
 def run(args):return subprocess.run([exe,*args],cwd=p,text=True,capture_output=True,timeout=10)
 assert run(['--config',root/'config/default-config.yml','list']).returncode==0
 r=run(['--config',p/'missing.yml','list']);assert r.returncode==1 and 'does not exist' in r.stderr
 for contents in ['version: "0.1.0"\nactive_profile: x\nprofiles: {}','version: "0.1.0"\nactive_profile: z\nprofiles: {x: {}}']:
  (p/'bad.yml').write_text(contents);r=run(['--config',p/'bad.yml','list']);assert r.returncode==1 and 'Active profile' in r.stderr and 'panicked' not in r.stderr
 (p/'preserve.yml').write_text('sentinel');assert run(['config','init','--file',p/'preserve.yml']).returncode==1 and (p/'preserve.yml').read_text()=='sentinel'
 for m in (root/'config/manifests').glob('*.yml'):
  r=run(['batch','--file',m]);assert r.returncode==1 and 'Batch contains no verified success' in r.stderr, r.stderr
 print('Shipped config + both manifests verified; explicit missing file, invalid profiles and overwrite protection passed.')
