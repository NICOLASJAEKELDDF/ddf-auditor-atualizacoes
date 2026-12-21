"""Monta, confere e publica uma versao enviada em envio/. Usado pelo workflow publicar.yml."""
import base64, glob, hashlib, json, os, re, subprocess, sys, tempfile
from pathlib import Path
APP = 'br.com.ddf.auditorfolha'
E_DIR, DIST = Path('envio'), Path('dist')
def sha(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''): h.update(b)
    return h.hexdigest()
def canonical(x): return json.dumps(x, sort_keys=True, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
def info(): return json.loads((E_DIR / 'envio.json').read_text(encoding='utf-8'))
def montar():
    e = info(); v = e['version']
    if not re.fullmatch(r'\d{1,4}\.\d{1,4}\.\d{1,4}', v): sys.exit('versao invalida')
    DIST.mkdir(exist_ok=True)
    for f in e['files']:
        name = f['name']
        if not re.fullmatch(r'[\w.-]+', name): sys.exit('nome invalido: ' + name)
        with open(DIST / name, 'wb') as out:
            for part in f['parts']:
                if not re.fullmatch(r'[\w.-]+', part): sys.exit('parte invalida')
                out.write((E_DIR / part).read_bytes())
        if sha(DIST / name) != f['sha256']: sys.exit('hash diferente: ' + name)
    env = json.loads((DIST / 'ddf-signed.json').read_text(encoding='utf-8'))
    if env.get('algorithm') != 'ECDSA-P256-SHA256': sys.exit('algoritmo invalido')
    p = env['payload']
    if p.get('appId') != APP or p.get('platform') != 'win32-x64' or p.get('version') != v: sys.exit('manifesto de outra versao/produto')
    with tempfile.TemporaryDirectory() as t:
        data, sig = Path(t, 'd'), Path(t, 's')
        data.write_bytes(canonical(p)); sig.write_bytes(base64.b64decode(env['signature']))
        ok = any(subprocess.run(['openssl', 'dgst', '-sha256', '-verify', k, '-signature', str(sig), str(data)],
                                capture_output=True).returncode == 0 for k in sorted(glob.glob('.github/chaves-publicas/*.pem')))
    if not ok: sys.exit('ASSINATURA NAO CONFERE: publicacao recusada')
    for pk in p['packages']:
        f = DIST / pk['file']
        if not f.is_file() or f.stat().st_size != pk['size'] or sha(f) != pk['sha256']: sys.exit('pacote nao confere: ' + pk['file'])
    print('Conferido:', v, [pk['file'] for pk in p['packages']])
def release():
    e = info(); tag = 'v' + e['version']
    if subprocess.run(['gh', 'release', 'view', tag], capture_output=True).returncode == 0: sys.exit('versao ja publicada: ' + tag)
    files = [str(DIST / f['name']) for f in e['files']]
    subprocess.run(['gh', 'release', 'create', tag, *files, '--title', 'DDF Auditor ' + e['version'],
                    '--notes', e.get('notes', ''), '--target', 'main', '--latest'], check=True)
    print('Publicado', tag)
if __name__ == '__main__': {'montar': montar, 'release': release}[sys.argv[1]]()
