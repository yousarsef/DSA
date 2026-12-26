#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
HardenGuard - audit et durcissement automatique
Cibles : Windows 10, Windows 11, Windows Server 2016, RedHat/RHEL 7, 8, 9

Usage :
  python hardenguard.py audit                      # audit seul + rapport HTML/JSON/CSV
  python hardenguard.py fix                        # simulation (dry-run) des corrections
  python hardenguard.py fix --apply                # applique les corrections SURES
  python hardenguard.py fix --apply --include-impactful   # + corrections a impact potentiel
  python hardenguard.py rollback <fichier_snapshot.json>
  python hardenguard.py audit --patch              # + correctifs de securite en attente
  python hardenguard.py export-gpo                 # genere script GPO + modele .inf + audit (Windows)
  python hardenguard.py consolidate DOSSIER        # tableau de bord du parc (rapports JSON de plusieurs machines)
  python hardenguard.py agent --server https://srv:8443 --enroll-key CLE   # agent central (voir hardenguard_server.py)
  python hardenguard.py audit --deep               # + parcours des systemes de fichiers (SUID, fichiers ouverts...)
  python hardenguard.py selftest                   # verifie l'integrite de la base de regles
  python hardenguard.py schedule                   # commande de planification (surveillance continue)
  python hardenguard.py list-rules

Options utiles : --out DIR  --exceptions exceptions.json  --rules extra_rules.json
                 --only ID1,ID2  --min-sev medium
Dependances : Python 3.6+ (bibliotheque standard uniquement).
A executer en administrateur (Windows) ou root (Linux).
"""
from __future__ import print_function
import argparse, csv, datetime, glob, html, json, os, platform, re, shutil, socket, stat, subprocess, sys, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor

IS_WIN = os.name == 'nt'
if IS_WIN:
    import winreg
    import ctypes

VERSION = '2.0.0'
SEV_W = {'critical': 10, 'high': 7, 'medium': 4, 'low': 1}
SEV_ORDER = ['critical', 'high', 'medium', 'low']
CTX = {'out': '.', 'backup_dir': None, 'backed': {}, 'reload_sshd': False}
LOCKS = {'sec': threading.Lock(), 'sshd': threading.Lock()}


class NA(Exception):
    """Controle non applicable sur ce systeme."""


# ----------------------------------------------------------------- utilitaires
def run(cmd, timeout=90, enc=None):
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
        enc = enc or ('cp850' if IS_WIN else 'utf-8')
        return p.returncode, p.stdout.decode(enc, 'replace'), p.stderr.decode(enc, 'replace')
    except Exception as e:  # commande absente, timeout...
        return 127, '', str(e)


def num(x):
    try:
        return int(str(x).strip())
    except Exception:
        return None


def eqv(a, b):
    na, nb = num(a), num(b)
    if na is not None and nb is not None:
        return na == nb
    return str(a).strip().lower() == str(b).strip().lower()


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin()) if IS_WIN else os.geteuid() == 0
    except Exception:
        return False


def backup_file(path):
    if path in CTX['backed']:
        return CTX['backed'][path]
    if CTX['backup_dir'] is None:
        CTX['backup_dir'] = os.path.join(CTX['out'], 'backups', datetime.datetime.now().strftime('%Y%m%d_%H%M%S'))
    dst = None
    if os.path.exists(path):
        if not os.path.isdir(CTX['backup_dir']):
            os.makedirs(CTX['backup_dir'])
        dst = os.path.join(CTX['backup_dir'], path.strip('/\\').replace('/', '__').replace('\\', '__').replace(':', ''))
        shutil.copy2(path, dst)
    CTX['backed'][path] = dst
    return dst


def restore_file(path, backup):
    if backup and os.path.exists(backup):
        shutil.copy2(backup, path)
    elif os.path.exists(path):
        os.remove(path)


def set_line(path, key, value, sep=' = ', ci=False):
    """Remplace (ou ajoute) 'key<sep>value' dans un fichier de configuration."""
    lines = open(path).read().splitlines() if os.path.exists(path) else []
    flags = re.I if ci else 0
    rx = re.compile(r'^\s*%s\s*(=|\s)' % re.escape(key), flags)
    idx = [i for i, l in enumerate(lines) if rx.match(l)]
    new = '%s%s%s' % (key, sep, value)
    if idx:
        lines[idx[-1]] = new
    else:
        lines.append(new)
    with open(path, 'w') as f:
        f.write('\n'.join(lines) + '\n')


def del_line(path, key):
    if not os.path.exists(path):
        return
    rx = re.compile(r'^\s*%s\s*(=|\s)' % re.escape(key))
    lines = [l for l in open(path).read().splitlines() if not rx.match(l)]
    with open(path, 'w') as f:
        f.write('\n'.join(lines) + ('\n' if lines else ''))


# --------------------------------------------------------- detection plateforme
def detect_platform(assume=None):
    if assume:
        tags = set(assume.split(','))
        return {'name': assume, 'tags': tags, 'family': 'win' if 'win' in tags else 'linux'}
    if IS_WIN:
        k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'SOFTWARE\Microsoft\Windows NT\CurrentVersion',
                           0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)

        def g(n, d=''):
            try:
                return winreg.QueryValueEx(k, n)[0]
            except OSError:
                return d
        build = int(g('CurrentBuildNumber', 0))
        pname, inst = g('ProductName'), g('InstallationType')
        server = 'server' in inst.lower() or 'server' in pname.lower()
        tags = {'win'}
        if server:
            tags.add('winserver')
            tags.add({14393: 'win2016', 17763: 'win2019', 20348: 'win2022'}.get(build, 'winserver_other'))
            name = 'Windows Server (build %d)' % build
            if build == 14393:
                name = 'Windows Server 2016'
        else:
            tags.add('winclient')
            tags.add('win11' if build >= 22000 else 'win10')
            name = ('Windows 11' if build >= 22000 else 'Windows 10') + ' (build %d)' % build
        return {'name': name, 'tags': tags, 'family': 'win'}
    info = {}
    try:
        for l in open('/etc/os-release'):
            if '=' in l:
                a, b = l.strip().split('=', 1)
                info[a] = b.strip('"')
    except Exception:
        pass
    major = (info.get('VERSION_ID', '0').split('.')[0])
    tags = {'linux'}
    if info.get('ID', '') in ('rhel', 'centos', 'rocky', 'almalinux', 'ol', 'fedora') or 'rhel' in info.get('ID_LIKE', ''):
        tags.add('rhel')
        tags.add('rhel' + major)
    return {'name': info.get('PRETTY_NAME', 'Linux'), 'tags': tags, 'family': 'linux'}


# ------------------------------------------------------------------- handlers
class Handler(object):
    def read(self, r):
        raise NotImplementedError

    def write(self, r, v):
        raise NotImplementedError

    def snapshot(self, r):
        return self.read(r)

    def restore(self, r, before):
        raise NotImplementedError


class RegH(Handler):
    def _split(self, r):
        hive, sub = r['key'].split('\\', 1)
        return {'HKLM': winreg.HKEY_LOCAL_MACHINE, 'HKCU': winreg.HKEY_CURRENT_USER}[hive], sub

    def read(self, r):
        h, sub = self._split(r)
        try:
            with winreg.OpenKey(h, sub, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
                return winreg.QueryValueEx(k, r['name'])[0]
        except OSError:
            return None

    def write(self, r, v):
        h, sub = self._split(r)
        with winreg.CreateKeyEx(h, sub, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as k:
            if r.get('rtype', 'dword') == 'sz':
                winreg.SetValueEx(k, r['name'], 0, winreg.REG_SZ, str(v))
            else:
                winreg.SetValueEx(k, r['name'], 0, winreg.REG_DWORD, int(v))

    def restore(self, r, before):
        if before is None:
            h, sub = self._split(r)
            try:
                with winreg.OpenKey(h, sub, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as k:
                    winreg.DeleteValue(k, r['name'])
            except OSError:
                pass
        else:
            self.write(r, before)


class WsvcH(RegH):
    """Service Windows : type de demarrage (4 = desactive)."""

    def read(self, r):
        return RegH.read(self, r)  # None si le service n'est pas installe

    def write(self, r, v):
        RegH.write(self, r, v)
        run(['sc', 'stop', r['svc']])


class AuditpolH(Handler):
    def read(self, r):
        rc, out, err = run(['auditpol', '/get', '/subcategory:' + r['guid'], '/r'])
        if rc != 0:
            raise NA('auditpol indisponible (droits admin requis ?)')
        rows = [x for x in csv.reader(out.splitlines()) if len(x) >= 5]
        if len(rows) < 2:
            raise NA('sortie auditpol inattendue')
        low = rows[-1][4].lower()  # localise : 'Succes et echec' / 'Success and Failure'
        return ('s' if 'succ' in low else '') + ('f' if ('chec' in low or 'failure' in low) else '')

    def write(self, r, v):
        rc, o, e = run(['auditpol', '/set', '/subcategory:' + r['guid'],
                        '/success:' + ('enable' if 's' in v else 'disable'),
                        '/failure:' + ('enable' if 'f' in v else 'disable')])
        if rc != 0:
            raise RuntimeError(e or o)

    def restore(self, r, before):
        self.write(r, before or '')


class SecpolH(Handler):
    cache = None

    def _export(self):
        with LOCKS['sec']:
            return self._export_nl()

    def _export_nl(self):
        if SecpolH.cache is not None:
            return SecpolH.cache
        fd, tmp = tempfile.mkstemp(suffix='.inf')
        os.close(fd)
        os.remove(tmp)
        rc, o, e = run(['secedit', '/export', '/cfg', tmp, '/areas', 'SECURITYPOLICY', '/quiet'])
        if rc != 0 or not os.path.exists(tmp):
            raise NA('secedit indisponible (droits admin requis ?)')
        raw = open(tmp, 'rb').read()
        os.remove(tmp)
        txt = raw.decode('utf-16', 'replace') if raw[:2] in (b'\xff\xfe', b'\xfe\xff') else raw.decode('utf-8', 'replace')
        d = {}
        for l in txt.splitlines():
            if '=' in l:
                a, b = l.split('=', 1)
                d[a.strip()] = b.strip().strip('"')
        SecpolH.cache = d
        return d

    def read(self, r):
        return self._export().get(r['key'])

    def write(self, r, v):
        d = tempfile.mkdtemp()
        inf, sdb = os.path.join(d, 'hg.inf'), os.path.join(d, 'hg.sdb')
        body = u'[Unicode]\r\nUnicode=yes\r\n[System Access]\r\n%s = %s\r\n[Version]\r\nsignature="$CHICAGO$"\r\nRevision=1\r\n' % (r['key'], v)
        with open(inf, 'wb') as f:
            f.write(b'\xff\xfe' + body.encode('utf-16-le'))
        rc, o, e = run(['secedit', '/configure', '/db', sdb, '/cfg', inf, '/areas', 'SECURITYPOLICY', '/quiet'])
        shutil.rmtree(d, True)
        SecpolH.cache = None
        if rc != 0:
            raise RuntimeError(e or o)

    def restore(self, r, before):
        if before is not None:
            self.write(r, before)


class SysctlH(Handler):
    conf = '/etc/sysctl.d/99-hardenguard.conf'

    def read(self, r):
        p = '/proc/sys/' + r['key'].replace('.', '/')
        if not os.path.exists(p):
            raise NA('parametre noyau absent')
        return open(p).read().strip()

    def write(self, r, v):
        rc, o, e = run(['sysctl', '-w', '%s=%s' % (r['key'], v)])
        if rc != 0:
            raise RuntimeError(e)
        set_line(self.conf, r['key'], v)

    def restore(self, r, before):
        run(['sysctl', '-w', '%s=%s' % (r['key'], before)])
        del_line(self.conf, r['key'])


class SshdH(Handler):
    path = '/etc/ssh/sshd_config'
    cache = None

    def read(self, r):
        with LOCKS['sshd']:
            self._load()
        return SshdH.cache.get(r['key'].lower())

    def _load(self):
        if SshdH.cache is None:
            rc, out, err = run(['sshd', '-T'])
            if rc != 0:
                raise NA('sshd -T indisponible (root requis / sshd absent)')
            d = {}
            for l in out.splitlines():
                if ' ' in l:
                    a, b = l.split(' ', 1)
                    d[a.lower()] = b.strip().lower()
            SshdH.cache = d
        return SshdH.cache.get(r['key'].lower())

    def snapshot(self, r):
        return {'path': self.path, 'backup': backup_file(self.path)}

    def write(self, r, v):
        lines, out, in_match = open(self.path).read().splitlines(), [], False
        for l in lines:
            if re.match(r'(?i)^\s*match\s', l):
                in_match = True
            if not in_match and re.match(r'(?i)^\s*%s\s' % re.escape(r['key']), l):
                out.append('# desactive par HardenGuard: ' + l)
            else:
                out.append(l)
        out.insert(0, '%s %s' % (r['key'], v))  # sshd : la premiere valeur rencontree gagne
        with open(self.path, 'w') as f:
            f.write('\n'.join(out) + '\n')
        rc, o, e = run(['sshd', '-t'])
        if rc != 0:
            restore_file(self.path, CTX['backed'].get(self.path))
            raise RuntimeError('sshd -t invalide, modification annulee: ' + e)
        SshdH.cache = None
        CTX['reload_sshd'] = True

    def restore(self, r, before):
        restore_file(before['path'], before['backup'])
        CTX['reload_sshd'] = True


class FileH(Handler):
    def read(self, r):
        import pwd
        if not os.path.exists(r['path']):
            raise NA('fichier absent')
        st = os.stat(r['path'])
        try:
            owner = pwd.getpwuid(st.st_uid).pw_name
        except KeyError:
            owner = str(st.st_uid)
        return {'mode': stat.S_IMODE(st.st_mode), 'owner': owner, 'uid': st.st_uid, 'gid': st.st_gid}

    def write(self, r, v):
        import pwd
        os.chmod(r['path'], r.get('fix', r['max']))
        try:
            os.chown(r['path'], pwd.getpwnam(r.get('owner', 'root')).pw_uid, -1)
        except KeyError:
            pass

    def restore(self, r, before):
        os.chmod(r['path'], before['mode'])
        os.chown(r['path'], before['uid'], before['gid'])


class KvH(Handler):
    def _path(self, r):
        for p in (r['path'] if isinstance(r['path'], list) else [r['path']]):
            if os.path.exists(p):
                return p
        raise NA('fichier de configuration absent')

    def read(self, r):
        p = self._path(r)
        rx = re.compile(r'^\s*%s\s*(?:=\s*|\s+)(\S.*?)\s*(?:#.*)?$' % re.escape(r['key']), re.I if r.get('ci') else 0)
        val = None
        for l in open(p):
            if l.lstrip().startswith('#'):
                continue
            m = rx.match(l.rstrip('\n'))
            if m:
                val = m.group(1)
        return val

    def snapshot(self, r):
        p = self._path(r)
        return {'path': p, 'backup': backup_file(p)}

    def write(self, r, v):
        set_line(self._path(r), r['key'], v, r.get('sep', ' '), r.get('ci', False))

    def restore(self, r, before):
        restore_file(before['path'], before['backup'])


class LsvcH(Handler):
    """Service systemd. mode 'off' : doit etre arrete/desactive. mode 'on' : actif et active."""

    def read(self, r):
        rc, out, err = run(['systemctl', 'is-enabled', r['unit']])
        if rc == 127:
            raise NA('systemd indisponible')
        en = out.strip() or ('absent' if ('No such file' in err or 'not found' in err) else err.strip()[:40])
        low = en.lower()
        if low in ('not-found', 'not found') or 'no such file' in low or 'not found' in low:
            en = 'absent'
        elif low in ('linked', 'linked-runtime', 'generated', 'transient', 'alias', 'masked-runtime'):
            en = 'static'  # ni active ni activable : equivalent a "desactive" pour nos controles
        act = run(['systemctl', 'is-active', r['unit']])[0] == 0
        if r['mode'] == 'off':
            return 'running' if act else en
        return '%s+%s' % (en, 'running' if act else 'stopped')

    def snapshot(self, r):
        rc, out, err = run(['systemctl', 'is-enabled', r['unit']])
        return {'enabled': out.strip(), 'active': run(['systemctl', 'is-active', r['unit']])[0] == 0}

    def write(self, r, v):
        run(['systemctl', 'disable' if r['mode'] == 'off' else 'enable', '--now', r['unit']])

    def restore(self, r, before):
        run(['systemctl', 'enable' if before['enabled'] == 'enabled' else 'disable', r['unit']])
        run(['systemctl', 'start' if before['active'] else 'stop', r['unit']])


class ModH(Handler):
    def read(self, r):
        rc, out, err = run(['modprobe', '-n', '-v', r['mod']])
        if rc == 127:
            raise NA('modprobe indisponible')
        t = (out + err).lower()
        if '/bin/true' in t or '/bin/false' in t:
            return 'blocked'
        return 'absent' if 'not found' in t else 'loadable'

    def _f(self, r):
        return '/etc/modprobe.d/hardenguard-%s.conf' % r['mod']

    def write(self, r, v):
        with open(self._f(r), 'w') as f:
            f.write('install %s /bin/true\n' % r['mod'])

    def restore(self, r, before):
        if os.path.exists(self._f(r)):
            os.remove(self._f(r))


class PkgH(Handler):
    def read(self, r):
        rc, o, e = run(['rpm', '-q', r['pkg']])
        if rc == 127:
            raise NA('rpm indisponible')
        return 'installed' if rc == 0 else 'absent'

    def write(self, r, v):
        tool = 'dnf' if shutil.which('dnf') else 'yum'
        rc, o, e = run([tool, '-y', 'remove', r['pkg']], timeout=600)
        if rc != 0:
            raise RuntimeError(e)

    def restore(self, r, before):
        pass  # non reversible automatiquement


class SelinuxH(Handler):
    cfg = '/etc/selinux/config'

    def read(self, r):
        rc, o, e = run(['getenforce'])
        if rc == 127:
            raise NA('SELinux indisponible')
        return o.strip().lower()

    def snapshot(self, r):
        return {'mode': self.read(r), 'backup': backup_file(self.cfg)}

    def write(self, r, v):
        run(['setenforce', '1'])
        set_line(self.cfg, 'SELINUX', 'enforcing', '=')

    def restore(self, r, before):
        run(['setenforce', '1' if before['mode'] == 'enforcing' else '0'])
        restore_file(self.cfg, before['backup'])


class FuncH(Handler):
    def read(self, r):
        return globals()[r['fn']](**r.get('args', {}))

    def write(self, r, v):
        raise RuntimeError('remediation manuelle')


def lx_empty_pw():
    try:
        bad = [l.split(':')[0] for l in open('/etc/shadow') if len(l.split(':')) > 1 and l.split(':')[1] == '']
    except (IOError, OSError):
        raise NA('/etc/shadow illisible')
    return (not bad, 'comptes sans mot de passe: ' + ','.join(bad) if bad else 'aucun')


def lx_uid0():
    bad = [l.split(':')[0] for l in open('/etc/passwd') if len(l.split(':')) > 2 and l.split(':')[2] == '0' and l.split(':')[0] != 'root']
    return (not bad, 'UID 0 autres que root: ' + ','.join(bad) if bad else 'aucun')


def lx_nopasswd():
    files, hits = ['/etc/sudoers'], []
    if os.path.isdir('/etc/sudoers.d'):
        files += [os.path.join('/etc/sudoers.d', f) for f in os.listdir('/etc/sudoers.d')]
    for f in files:
        try:
            for l in open(f):
                if 'NOPASSWD' in l and not l.lstrip().startswith('#'):
                    hits.append(os.path.basename(f))
        except (IOError, OSError):
            pass
    return (not hits, 'NOPASSWD dans: ' + ','.join(sorted(set(hits))) if hits else 'aucun')


# =============================================================== v2 : PowerShell, nouveaux handlers, controles contextuels
_PS = {}
PLAT = {'tags': set()}
LOOPBACK = ('127.0.0.1', '::1', '127.0.0.53', '127.0.0.54', 'localhost')
RISKY_PORTS = {21: 'FTP', 23: 'Telnet', 69: 'TFTP', 111: 'rpcbind', 512: 'rexec', 513: 'rlogin', 514: 'rsh', 2049: 'NFS', 5900: 'VNC', 5901: 'VNC'}


def as_list(x):
    return [] if x is None else (x if isinstance(x, list) else [x])


def ps(script, timeout=120):
    """PowerShell -> JSON decode (resultat mis en cache pour la duree de l'execution)."""
    if script in _PS:
        return _PS[script]
    full = '[Console]::OutputEncoding=[Text.Encoding]::UTF8;$ProgressPreference="SilentlyContinue";' + script
    rc, out, err = run(['powershell', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', full], timeout, 'utf-8')
    if rc != 0:
        raise NA('PowerShell : ' + (err.strip() or out.strip() or 'indisponible')[:90])
    out = out.strip()
    try:
        data = json.loads(out) if out else None
    except ValueError:
        raise NA('sortie PowerShell invalide')
    _PS[script] = data
    return data


def ps_exec(script, timeout=600):
    _PS.clear()
    rc, out, err = run(['powershell', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', script], timeout, 'utf-8')
    _PS.clear()
    if rc != 0:
        raise RuntimeError((err or out).strip()[:200])
    return out


def secedit_apply(section, key, value):
    d = tempfile.mkdtemp()
    inf, sdb = os.path.join(d, 'hg.inf'), os.path.join(d, 'hg.sdb')
    body = u'[Unicode]\r\nUnicode=yes\r\n%s\r\n%s = %s\r\n[Version]\r\nsignature="$CHICAGO$"\r\nRevision=1\r\n' % (section, key, value)
    with open(inf, 'wb') as f:
        f.write(b'\xff\xfe' + body.encode('utf-16-le'))
    rc, o, e = run(['secedit', '/configure', '/db', sdb, '/cfg', inf, '/areas', 'SECURITYPOLICY', '/quiet'])
    shutil.rmtree(d, True)
    SecpolH.cache = None
    if rc != 0:
        raise RuntimeError(e or o)


class PrivH(SecpolH):
    """Droits utilisateur (Privilege Rights) : ensemble de SID/comptes."""

    def read(self, r):
        v = self._export().get(r['key'], '')
        return sorted(set(t.strip().lstrip('*').upper() for t in v.split(',') if t.strip()))

    @staticmethod
    def _fmt(toks):
        return ','.join(('*' + t) if t.upper().startswith('S-1-') else t for t in toks)

    def write(self, r, v):
        toks = sorted(set(x.upper() for x in v))
        if r.get('op') == 'contains':
            toks = sorted(set(self.read(r)) | set(toks))
        secedit_apply('[Privilege Rights]', r['key'], self._fmt(toks))

    def restore(self, r, before):
        if before is not None:
            secedit_apply('[Privilege Rights]', r['key'], self._fmt(before))


class FwH(Handler):
    """Pare-feu Windows : etat reel des profils (independant de la presence d'une GPO)."""

    def read(self, r):
        d = ps('Get-NetFirewallProfile | Select-Object Name,@{n="E";e={"$($_.Enabled)"}},@{n="I";e={"$($_.DefaultInboundAction)"}} | ConvertTo-Json -Compress')
        for p in as_list(d):
            if str(p.get('Name')).lower() == r['profile'].lower():
                if r.get('prop') == 'In':
                    return str(p.get('I')).lower()
                return 1 if str(p.get('E')).lower() == 'true' else 0
        raise NA('profil absent')

    def _set(self, r, v):
        if r.get('prop') == 'In':
            ps_exec('Set-NetFirewallProfile -Profile %s -DefaultInboundAction %s' % (r['profile'], 'Block' if str(v).lower() == 'block' else 'Allow'))
        else:
            ps_exec('Set-NetFirewallProfile -Profile %s -Enabled %s' % (r['profile'], 'True' if int(v) else 'False'))

    def write(self, r, v):
        self._set(r, v)

    def restore(self, r, before):
        if before is not None and str(before) != 'notconfigured':
            self._set(r, before)


class WfeatH(Handler):
    """Fonctionnalites Windows obsoletes (SMB1, PowerShell v2, Telnet...)."""

    def _srv(self):
        return 'winserver' in PLAT['tags']

    def read(self, r):
        if self._srv():
            d = ps('$f=Get-WindowsFeature -Name %s -ErrorAction SilentlyContinue; @{S="$($f.InstallState)"}|ConvertTo-Json -Compress' % r['server'])
            return {'installed': 'enabled', 'available': 'disabled', 'removed': 'absent'}.get(((d or {}).get('S') or '').lower(), 'absent')
        d = ps('$f=Get-WindowsOptionalFeature -Online -FeatureName %s -ErrorAction SilentlyContinue; @{S="$($f.State)"}|ConvertTo-Json -Compress' % r['client'])
        return {'enabled': 'enabled', 'enablepending': 'enabled', 'disabled': 'disabled', 'disablepending': 'disabled'}.get(((d or {}).get('S') or '').lower(), 'absent')

    def write(self, r, v):
        if self._srv():
            ps_exec('Uninstall-WindowsFeature -Name %s | Out-Null' % r['server'])
        else:
            ps_exec('Disable-WindowsOptionalFeature -Online -FeatureName %s -NoRestart | Out-Null' % r['client'])

    def restore(self, r, before):
        if before == 'enabled':
            if self._srv():
                ps_exec('Install-WindowsFeature -Name %s | Out-Null' % r['server'])
            else:
                ps_exec('Enable-WindowsOptionalFeature -Online -FeatureName %s -NoRestart | Out-Null' % r['client'])


class FileGlobH(Handler):
    def _files(self, r):
        return sorted(set(p for pat in r['globs'] for p in glob.glob(pat) if os.path.isfile(p)))

    def read(self, r):
        import pwd
        files = self._files(r)
        if not files:
            raise NA('aucun fichier')
        bad = []
        for p in files:
            st = os.stat(p)
            try:
                owner = pwd.getpwuid(st.st_uid).pw_name
            except KeyError:
                owner = str(st.st_uid)
            if (stat.S_IMODE(st.st_mode) & ~r['max']) or owner != r.get('owner', 'root'):
                bad.append('%s(%s)' % (os.path.basename(p), oct(stat.S_IMODE(st.st_mode)).replace('0o', '0')))
        return (not bad, ('%d/%d non conformes : %s' % (len(bad), len(files), ', '.join(bad[:5]))) if bad else '%d fichier(s) conforme(s)' % len(files))

    def snapshot(self, r):
        return [[p, stat.S_IMODE(os.stat(p).st_mode), os.stat(p).st_uid, os.stat(p).st_gid] for p in self._files(r)]

    def write(self, r, v):
        import pwd
        uid = pwd.getpwnam(r.get('owner', 'root')).pw_uid
        for p in self._files(r):
            st = os.stat(p)
            if stat.S_IMODE(st.st_mode) & ~r['max']:
                os.chmod(p, r['max'])
            if st.st_uid != uid:
                os.chown(p, uid, -1)

    def restore(self, r, before):
        for p, m, u, g in before or []:
            if os.path.exists(p):
                os.chmod(p, m)
                os.chown(p, u, g)


AUDIT_RULES_FILE = '/etc/audit/rules.d/99-hardenguard.rules'
AUDIT_CHECKS = [('identite (passwd/shadow)', [r'/etc/passwd', r'/etc/shadow']), ('sudoers', [r'/etc/sudoers']),
                ('modules noyau', [r'init_module|finit_module']), ('horloge', [r'adjtimex|settimeofday']),
                ('montages', [r'\bmount\b']), ('connexions', [r'lastlog|faillock|tallylog'])]


def audit_baseline():
    L = ['# HardenGuard - regles de base (journalisation des modifications sensibles)']
    for p, k in (('/etc/group', 'identity'), ('/etc/passwd', 'identity'), ('/etc/gshadow', 'identity'), ('/etc/shadow', 'identity'),
                 ('/etc/security/opasswd', 'identity'), ('/etc/sudoers', 'scope'), ('/etc/sudoers.d/', 'scope'), ('/var/log/lastlog', 'logins'),
                 ('/var/run/faillock/', 'logins'), ('/etc/localtime', 'time-change'), ('/etc/ssh/sshd_config', 'sshd'),
                 ('/etc/hosts', 'system-locale'), ('/etc/selinux/', 'MAC-policy')):
        if os.path.exists(p):
            L.append('-w %s -p wa -k %s' % (p, k))
    if platform.machine() in ('x86_64', 'aarch64'):
        L += ['-a always,exit -F arch=b64 -S adjtimex -S settimeofday -S clock_settime -k time-change',
              '-a always,exit -F arch=b64 -S init_module -S finit_module -S delete_module -k modules',
              '-a always,exit -F arch=b64 -S mount -F auid>=1000 -F auid!=4294967295 -k mounts',
              '-a always,exit -F arch=b64 -S sethostname -S setdomainname -k system-locale']
    return '\n'.join(L) + '\n'


def _load_audit_rules():
    rc, o, e = (127, '', '')
    if shutil.which('augenrules'):
        rc, o, e = run(['augenrules', '--load'])
    if rc != 0:
        rc, o, e = run(['auditctl', '-R', AUDIT_RULES_FILE])
    return rc, e or o


class AuditRulesH(Handler):
    def read(self, r):
        rc, out, err = run(['auditctl', '-l'])
        if rc != 0:
            raise NA('auditctl indisponible (auditd absent ou droits insuffisants)')
        if 'No rules' in out:
            out = ''
        missing = [n for n, pats in AUDIT_CHECKS if not all(re.search(p, out) for p in pats)]
        return (not missing, ('regles manquantes : ' + ', '.join(missing)) if missing else 'regles de base presentes')

    def snapshot(self, r):
        return {'path': AUDIT_RULES_FILE, 'backup': backup_file(AUDIT_RULES_FILE)}

    def write(self, r, v):
        with open(AUDIT_RULES_FILE, 'w') as f:
            f.write(audit_baseline())
        os.chmod(AUDIT_RULES_FILE, 0o600)
        rc, msg = _load_audit_rules()
        if rc != 0:
            restore_file(AUDIT_RULES_FILE, CTX['backed'].get(AUDIT_RULES_FILE))
            raise RuntimeError('chargement des regles audit refuse : ' + msg[:120])

    def restore(self, r, before):
        restore_file(before['path'], before['backup'])
        _load_audit_rules()


class DropinH(Handler):
    """Directive de configuration recherchee dans des fichiers ; corrigee par un fichier .d dedie (reversible)."""

    def read(self, r):
        found = None
        for pat in r['search']:
            for p in sorted(glob.glob(pat)):
                try:
                    lines = open(p, errors='ignore').read().splitlines()
                except (IOError, OSError):
                    continue
                for l in lines:
                    if l.lstrip().startswith('#'):
                        continue
                    m = re.search(r['pattern'], l)
                    if not m:
                        continue
                    if 'maxval' in r:
                        v = int(m.group(1))
                        if r.get('minval', 0) <= v <= r['maxval']:
                            return 'present'
                        found = 'valeur %d hors limites' % v
                    else:
                        return 'present'
        return found

    def snapshot(self, r):
        return {'path': r['path'], 'backup': backup_file(r['path'])}

    def write(self, r, v):
        with open(r['path'], 'w') as f:
            f.write(r['content'])
        os.chmod(r['path'], r.get('mode', 0o644))
        if r.get('validate'):
            rc, o, e = run([x.replace('{path}', r['path']) for x in r['validate']])
            if rc != 0:
                os.remove(r['path'])
                raise RuntimeError('validation refusee : ' + (e or o)[:120])

    def restore(self, r, before):
        restore_file(before['path'], before['backup'])


# --- controles Windows (PowerShell / registre)
def win_defender():
    d = ps('Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled,AntivirusSignatureAge | ConvertTo-Json -Compress')
    if not d:
        raise NA('Defender indisponible (antivirus tiers ?)')
    age = d.get('AntivirusSignatureAge')
    ok = bool(d.get('RealTimeProtectionEnabled')) and (age is None or age <= 7)
    return (ok, 'temps reel=%s, age des signatures=%s j' % (d.get('RealTimeProtectionEnabled'), age))


def win_bitlocker():
    d = ps('$v=(New-Object -ComObject Shell.Application).NameSpace($env:SystemDrive).Self.ExtendedProperty("System.Volume.BitLockerProtection");@{P=$v}|ConvertTo-Json -Compress')
    p = (d or {}).get('P')
    if p is None:
        raise NA('etat BitLocker indisponible')
    return (p == 1, 'protection du volume systeme : %s' % {0: 'inactive', 1: 'active', 2: 'suspendue/inconnue'}.get(p, p))


def win_secureboot():
    d = ps('try{@{S=[bool](Confirm-SecureBootUEFI)}|ConvertTo-Json -Compress}catch{@{S=$null}|ConvertTo-Json -Compress}')
    s = (d or {}).get('S')
    if s is None:
        raise NA('BIOS legacy ou etat indisponible')
    return (bool(s), 'Secure Boot %s' % ('actif' if s else 'inactif'))


def win_dep():
    rc, out, err = run(['bcdedit', '/enum', '{current}'])
    if rc != 0:
        raise NA('bcdedit indisponible (droits admin)')
    m = re.search(r'(?im)^\s*nx\s+(\S+)', out)
    v = m.group(1).lower() if m else 'inconnu'
    return (v in ('optout', 'alwayson'), 'DEP (nx) = %s' % v)


def win_local_admins():
    d = as_list(ps('Get-LocalGroupMember -SID S-1-5-32-544 | Select-Object -ExpandProperty Name | ConvertTo-Json -Compress'))
    return (len(d) <= 4, '%d membre(s) : %s' % (len(d), ', '.join(str(x) for x in d[:8])))


def win_builtin_admin():
    d = ps('$u=Get-LocalUser | Where-Object {$_.SID.Value -like "*-500"};@{E=[bool]$u.Enabled;N=$u.Name}|ConvertTo-Json -Compress')
    if not d:
        raise NA('compte introuvable')
    return (not d.get('E'), 'compte %s : %s' % (d.get('N'), 'actif' if d.get('E') else 'desactive'))


def win_acc_nopwd():
    bad = [u['Name'] for u in as_list(ps('Get-LocalUser | Where-Object Enabled | Select-Object Name,PasswordRequired | ConvertTo-Json -Compress')) if u.get('PasswordRequired') is False]
    return (not bad, ('comptes actifs sans mot de passe obligatoire : ' + ', '.join(bad)) if bad else 'tous les comptes actifs exigent un mot de passe')


def win_acc_noexpire():
    bad = [u['Name'] for u in as_list(ps('Get-LocalUser | Where-Object Enabled | Select-Object Name,PasswordExpires | ConvertTo-Json -Compress')) if u.get('PasswordExpires') is None]
    return (not bad, ('mot de passe sans expiration : ' + ', '.join(bad)) if bad else 'tous les mots de passe expirent')


def unquoted_path(p):
    """Vrai si le chemin de binaire de service contient un espace avant l'executable et n'est pas entre guillemets."""
    p = (p or '').strip()
    if not p or p.startswith('"') or p.startswith('\\') or p.lower().startswith('system32\\'):
        return False
    m = re.search(r'(?i)\.(exe|bat|cmd|com)\b', p)
    head = p[:m.end()] if m else p.split(' -')[0].split(' /')[0]
    return ' ' in head


def win_unquoted():
    if not IS_WIN:
        raise NA('Windows uniquement')
    bad = []
    k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'SYSTEM\CurrentControlSet\Services', 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
    i = 0
    while True:
        try:
            name = winreg.EnumKey(k, i)
        except OSError:
            break
        i += 1
        try:
            with winreg.OpenKey(k, name) as sk:
                path = winreg.QueryValueEx(sk, 'ImagePath')[0]
            if isinstance(path, str) and unquoted_path(os.path.expandvars(path) if path.startswith('%') else path):
                bad.append(name)
        except OSError:
            continue
    return (not bad, ('%d service(s) avec chemin non cite : %s' % (len(bad), ', '.join(bad[:6]))) if bad else 'aucun chemin de service non cite')


def listen_report(items):
    exposed = sorted(set((p, n) for a, p, n in items if a not in LOOPBACK))
    risky = [(p, n) for p, n in exposed if p in RISKY_PORTS]
    inv = ', '.join('%d%s' % (p, '(%s)' % n if n else '') for p, n in exposed[:15]) + (' ...' if len(exposed) > 15 else '')
    if risky:
        return (False, 'ports legacy/a risque en ecoute : ' + ', '.join('%d %s' % (p, RISKY_PORTS[p]) for p, n in risky) + ' | ' + inv)
    return (None, '%d port(s) TCP exposes : %s' % (len(exposed), inv or 'aucun'))


def win_listening():
    d = as_list(ps('Get-NetTCPConnection -State Listen | ForEach-Object {[pscustomobject]@{P=$_.LocalPort;A="$($_.LocalAddress)";N=(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}} | ConvertTo-Json -Compress', 180))
    return listen_report([(x.get('A'), int(x.get('P')), x.get('N') or '') for x in d])


# --- controles Linux
def _ss_listen():
    rc, out, err = run(['ss', '-ltnp'])
    if rc != 0:
        raise NA('ss indisponible')
    res = []
    for l in out.splitlines()[1:]:
        p = l.split()
        if len(p) < 4:
            continue
        addr, _, port = p[3].rpartition(':')
        m = re.search(r'\(\("([^"]+)"', l)
        try:
            res.append((addr.strip('[]'), int(port), m.group(1) if m else ''))
        except ValueError:
            continue
    return res


def lx_listening():
    return listen_report(_ss_listen())


def lx_timesync():
    if run(['systemctl', '--version'])[0] == 127:
        raise NA('systemd indisponible')
    for u in ('chronyd', 'ntpd', 'systemd-timesyncd'):
        if run(['systemctl', 'is-active', u + '.service'])[0] == 0:
            return (True, '%s actif' % u)
    return (False, 'aucun service de synchronisation horaire actif')


def lx_grub_pw():
    files = [f for f in ('/boot/grub2/user.cfg', '/boot/grub2/grub.cfg', '/boot/efi/EFI/redhat/user.cfg', '/boot/efi/EFI/redhat/grub.cfg') if os.path.exists(f)]
    if not files:
        raise NA('GRUB introuvable')
    for f in files:
        try:
            t = open(f, errors='ignore').read()
        except (IOError, OSError):
            raise NA('GRUB illisible (droits)')
        if 'GRUB2_PASSWORD' in t or 'password_pbkdf2' in t:
            return (True, 'mot de passe GRUB defini')
    return (False, 'aucun mot de passe GRUB')


def lx_faillock():
    bad = []
    for f in ('/etc/pam.d/system-auth', '/etc/pam.d/password-auth'):
        try:
            t = open(f).read()
        except (IOError, OSError):
            raise NA('fichiers PAM absents')
        if not re.search(r'^[^#\n]*pam_(faillock|tally2)', t, re.M):
            bad.append(os.path.basename(f))
    return (not bad, ('verrouillage de compte absent dans : ' + ', '.join(bad)) if bad else 'pam_faillock/pam_tally2 configure')


def lx_pwhistory():
    best, seen = 0, False
    for f in ('/etc/pam.d/system-auth', '/etc/pam.d/password-auth', '/etc/security/pwhistory.conf'):
        try:
            t = open(f).read()
        except (IOError, OSError):
            continue
        seen = True
        for m in re.finditer(r'^[^#\n]*remember\s*=\s*(\d+)', t, re.M):
            best = max(best, int(m.group(1)))
    if not seen:
        raise NA('fichiers PAM absents')
    return (best >= 5, 'historique des mots de passe = %d' % best)


def lx_crypto_policy():
    rc, out, err = run(['update-crypto-policies', '--show'])
    if rc != 0:
        raise NA('crypto-policies indisponible')
    v = out.strip()
    return (not ('LEGACY' in v.upper() or 'SHA1' in v.upper()), 'politique crypto : %s' % v)


def lx_home_perms():
    bad = []
    for d in glob.glob('/home/*'):
        if os.path.isdir(d) and (stat.S_IMODE(os.stat(d).st_mode) & 0o027):
            bad.append('%s(%s)' % (d, oct(stat.S_IMODE(os.stat(d).st_mode)).replace('0o', '0')))
    return (not bad, ('repertoires trop ouverts : ' + ', '.join(bad[:6])) if bad else 'repertoires personnels <= 0750')


def lx_repo_gpg():
    bad = []
    for f in glob.glob('/etc/yum.repos.d/*.repo'):
        cur, d = None, {}
        for l in open(f, errors='ignore'):
            l = l.strip()
            if l.startswith('['):
                cur = l.strip('[]')
                d[cur] = {}
            elif '=' in l and cur and not l.startswith('#'):
                k, v = l.split('=', 1)
                d[cur][k.strip().lower()] = v.strip()
        bad += [s for s, o in d.items() if o.get('enabled', '1') != '0' and o.get('gpgcheck', '1') == '0']
    return (not bad, ('depots sans verification GPG : ' + ', '.join(bad[:6])) if bad else 'tous les depots actifs verifient la signature')


def lx_system_shells():
    oks = ('/sbin/nologin', '/usr/sbin/nologin', '/bin/false', '/sbin/shutdown', '/sbin/halt', '/bin/sync')
    bad = []
    for l in open('/etc/passwd'):
        p = l.split(':')
        if len(p) >= 7 and p[2].isdigit() and int(p[2]) < 1000 and p[0] not in ('root', 'sync', 'shutdown', 'halt') and p[6].strip() not in oks:
            bad.append('%s(%s)' % (p[0], p[6].strip()))
    return (not bad, ('comptes systeme avec shell de connexion : ' + ', '.join(bad[:6])) if bad else 'comptes systeme sans shell de connexion')


def lx_reboot():
    rc, out, err = run(['needs-restarting', '-r'], 120)
    if rc == 127:
        raise NA('needs-restarting indisponible (dnf-utils/yum-utils)')
    if rc == 1:
        return (False, 'redemarrage requis (noyau ou bibliotheques mis a jour)')
    return (True, 'aucun redemarrage requis')


def lx_mount(path, need, optional=False):
    for l in open('/proc/mounts'):
        p = l.split()
        if len(p) > 3 and p[1] == path:
            miss = [o for o in need if o not in p[3].split(',')]
            return (not miss, ('options manquantes sur %s : %s' % (path, ','.join(miss))) if miss else '%s monte avec %s' % (path, ','.join(need)))
    if optional:
        raise NA('%s n\'est pas un montage separe' % path)
    return (False, '%s n\'est pas un montage separe' % path)


FS_LOCAL = ('xfs', 'ext2', 'ext3', 'ext4', 'btrfs')
SCAN_EXCL = ('/var/lib/containers', '/var/lib/docker', '/var/lib/kubelet', '/var/lib/containerd', '/proc', '/sys')
STD_SUID_DIRS = ('/usr/bin/', '/usr/sbin/', '/bin/', '/sbin/', '/usr/libexec/', '/usr/lib/', '/usr/lib64/', '/usr/local/bin/', '/usr/local/sbin/')


def _find_all(args, timeout=240):
    mps = sorted(set(l.split()[1] for l in open('/proc/mounts') if len(l.split()) > 2 and l.split()[2] in FS_LOCAL))
    res = []
    for mp in mps:
        rc, out, err = run(['find', mp, '-xdev'] + args + ['-print'], timeout)
        if rc == 127:
            raise NA('find indisponible ou delai depasse')
        res += [x for x in out.splitlines() if x and not x.startswith(SCAN_EXCL)]
    return sorted(set(res))


def _deep(args, label, flt=None):
    files = _find_all(args)
    if flt:
        files = [f for f in files if flt(f)]
    return (not files, ('%d %s : %s' % (len(files), label, ', '.join(files[:5]))) if files else 'aucun %s' % label)


def lx_ww_files():
    return _deep(['-type', 'f', '-perm', '-0002'], 'fichier(s) modifiables par tous')


def lx_ww_dirs():
    return _deep(['-type', 'd', '-perm', '-0002', '!', '-perm', '-1000'], 'repertoire(s) modifiables par tous sans sticky bit')


def lx_unowned():
    return _deep(['(', '-nouser', '-o', '-nogroup', ')'], 'fichier(s) sans proprietaire valide')


def lx_suid():
    return _deep(['-type', 'f', '(', '-perm', '-4000', '-o', '-perm', '-2000', ')'], 'binaire(s) SUID/SGID hors repertoires systeme', lambda f: not f.startswith(STD_SUID_DIRS))


HANDLERS = {'reg': RegH(), 'wsvc': WsvcH(), 'auditpol': AuditpolH(), 'secpol': SecpolH(), 'sysctl': SysctlH(),
            'sshd': SshdH(), 'file': FileH(), 'kv': KvH(), 'lsvc': LsvcH(), 'mod': ModH(), 'pkg': PkgH(),
            'selinux': SelinuxH(), 'func': FuncH(), 'secpriv': PrivH(), 'fw': FwH(), 'winfeat': WfeatH(),
            'fileglob': FileGlobH(), 'auditrules': AuditRulesH(), 'dropin': DropinH()}


# --------------------------------------------------------------------- regles
def R(**kw):
    kw.setdefault('impact', 'safe')
    kw.setdefault('note', '')
    kw.setdefault('manual', '')
    return kw


RULES = []
POL = r'HKLM\SOFTWARE\Policies\Microsoft'
LSA = r'HKLM\SYSTEM\CurrentControlSet\Control\Lsa'
SYS = r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'


def reg(id, title, sev, cat, key, name, op, exp, fix=None, **kw):
    RULES.append(R(id=id, title=title, sev=sev, cat=cat, os=kw.pop('os', ['win']), type='reg',
                   key=key, name=name, op=op, exp=exp, fix=fix, **kw))


# --- Windows : registre
reg('WIN-001', 'SMBv1 desactive cote serveur', 'critical', 'Reseau', LSA.replace('Control\\Lsa', 'Services\\LanmanServer\\Parameters'), 'SMB1', 'eq', 0)
reg('WIN-002', 'Pilote client SMBv1 (mrxsmb10) desactive', 'high', 'Reseau', r'HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb10', 'Start', 'eq', 4, absent_ok=True)
reg('WIN-003', 'Hash LM non stockes', 'high', 'Authentification', LSA, 'NoLMHash', 'eq', 1)
reg('WIN-004', 'NTLMv2 uniquement (LmCompatibilityLevel=5)', 'high', 'Authentification', LSA, 'LmCompatibilityLevel', 'ge', 5, 5,
    impact='impactful', note='Peut casser des applications/NAS anciens qui utilisent NTLMv1.')
reg('WIN-005', 'WDigest : pas de mot de passe en clair en memoire', 'critical', 'Authentification', r'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest', 'UseLogonCredential', 'eq', 0, absent_ok=True)
reg('WIN-006', 'Protection LSA (RunAsPPL)', 'high', 'Authentification', LSA, 'RunAsPPL', 'ge', 1, 1,
    impact='impactful', note='Redemarrage requis ; verifier compatibilite EDR/pilotes d\'authentification.')
reg('WIN-007', 'Enumeration anonyme restreinte (RestrictAnonymous)', 'medium', 'Authentification', LSA, 'RestrictAnonymous', 'ge', 1, 1)
reg('WIN-008', 'Enumeration anonyme SAM restreinte', 'high', 'Authentification', LSA, 'RestrictAnonymousSAM', 'eq', 1)
reg('WIN-009', 'Signature SMB obligatoire (serveur)', 'high', 'Reseau', r'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters', 'RequireSecuritySignature', 'eq', 1,
    impact='impactful', note='Leger impact performance ; clients tres anciens incompatibles.')
reg('WIN-010', 'Signature SMB obligatoire (client)', 'high', 'Reseau', r'HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters', 'RequireSecuritySignature', 'eq', 1, impact='impactful')
reg('WIN-011', 'UAC active', 'high', 'Systeme', SYS, 'EnableLUA', 'eq', 1)
reg('WIN-012', 'UAC : invite de consentement admin sur bureau securise', 'medium', 'Systeme', SYS, 'ConsentPromptBehaviorAdmin', 'in', [1, 2], 2)
reg('WIN-013', 'Execution automatique (AutoRun) desactivee', 'medium', 'Systeme', r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'NoDriveTypeAutoRun', 'eq', 255)
reg('WIN-014', 'RDP : authentification NLA obligatoire', 'high', 'Acces distant', r'HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp', 'UserAuthentication', 'eq', 1)
reg('WIN-015', 'RDP : chiffrement eleve minimum', 'medium', 'Acces distant', POL + r'\Windows NT\Terminal Services', 'MinEncryptionLevel', 'ge', 3, 3)
reg('WIN-016', 'Assistance a distance desactivee', 'medium', 'Acces distant', POL + r'\Windows NT\Terminal Services', 'fAllowToGetHelp', 'eq', 0)
reg('WIN-017', 'PowerShell : journalisation des blocs de script', 'medium', 'Journalisation', POL + r'\Windows\PowerShell\ScriptBlockLogging', 'EnableScriptBlockLogging', 'eq', 1)
for pid, prof in (('018', 'DomainProfile'), ('019', 'StandardProfile'), ('020', 'PublicProfile')):
    reg('WIN-' + pid, 'Pare-feu Windows actif (%s)' % prof, 'high', 'Reseau', POL + r'\WindowsFirewall' + '\\' + prof, 'EnableFirewall', 'eq', 1,
        note='Verifie la configuration par GPO/strategie ; absent = non impose.')
reg('WIN-021', 'Journal Securite >= 192 Mo', 'medium', 'Journalisation', POL + r'\Windows\EventLog\Security', 'MaxSize', 'ge', 196608, 196608)
reg('WIN-022', 'LLMNR desactive', 'medium', 'Reseau', POL + r'\Windows NT\DNSClient', 'EnableMulticast', 'eq', 0)
reg('WIN-023', 'WinRM : trafic non chiffre interdit (service)', 'high', 'Acces distant', POL + r'\Windows\WinRM\Service', 'AllowUnencryptedTraffic', 'eq', 0, absent_ok=True)
reg('WIN-024', 'WinRM : trafic non chiffre interdit (client)', 'high', 'Acces distant', POL + r'\Windows\WinRM\Client', 'AllowUnencryptedTraffic', 'eq', 0, absent_ok=True)
reg('WIN-025', 'AlwaysInstallElevated desactive', 'high', 'Systeme', POL + r'\Windows\Installer', 'AlwaysInstallElevated', 'eq', 0, absent_ok=True)
reg('WIN-026', 'Virtualization Based Security active', 'high', 'Systeme', r'HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard', 'EnableVirtualizationBasedSecurity', 'eq', 1,
    impact='impactful', note='Necessite materiel compatible et redemarrage.')
reg('WIN-027', 'Identifiants de domaine mis en cache <= 4', 'medium', 'Authentification', r'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon', 'CachedLogonsCount', 'le', 4, 4,
    rtype='sz', impact='impactful', note='Les portables hors ligne perdent la connexion hors-domaine pour les comptes non caches.')
reg('WIN-028', 'Dernier utilisateur non affiche a la connexion', 'low', 'Systeme', SYS, 'DontDisplayLastUserName', 'eq', 1)
reg('WIN-029', 'Verrouillage de session <= 15 min', 'medium', 'Systeme', SYS, 'InactivityTimeoutSecs', 'range', [1, 900], 900)
reg('WIN-030', 'Telemetrie limitee (<= 1)', 'low', 'Vie privee', POL + r'\Windows\DataCollection', 'AllowTelemetry', 'le', 1, 1, os=['winclient'])

# --- Windows : services
for sid, svc, sev, os_, imp in (('040', 'RemoteRegistry', 'medium', ['win'], 'impactful'),
                                 ('041', 'Spooler', 'medium', ['winserver'], 'impactful'),
                                 ('042', 'SSDPSRV', 'low', ['win'], 'safe'),
                                 ('043', 'upnphost', 'low', ['win'], 'safe')):
    RULES.append(R(id='WIN-' + sid, title='Service %s desactive' % svc, sev=sev, cat='Services', os=os_, type='wsvc',
                   key=r'HKLM\SYSTEM\CurrentControlSet\Services\%s' % svc, name='Start', svc=svc, op='eq', exp=4, fix=4,
                   absent_ok=True, impact=imp, note='Verifier qu\'aucun outil d\'administration/impression n\'en depend.' if imp == 'impactful' else ''))

# --- Windows : politique de securite locale (secedit)
POLN = 'Machines jointes au domaine : appliquer via GPO (la strategie locale est ecrasee).'
for sid, title, key, op, exp, fix, sev in (
        ('050', 'Longueur minimale du mot de passe >= 14', 'MinimumPasswordLength', 'ge', 14, 14, 'high'),
        ('051', 'Complexite du mot de passe activee', 'PasswordComplexity', 'eq', 1, 1, 'medium'),
        ('052', 'Age maximal du mot de passe <= 365 j', 'MaximumPasswordAge', 'range', [1, 365], 365, 'medium'),
        ('053', 'Age minimal du mot de passe >= 1 j', 'MinimumPasswordAge', 'ge', 1, 1, 'low'),
        ('054', 'Historique des mots de passe >= 24', 'PasswordHistorySize', 'ge', 24, 24, 'medium'),
        ('055', 'Seuil de verrouillage de compte entre 1 et 10', 'LockoutBadCount', 'range', [1, 10], 5, 'high'),
        ('056', 'Duree de verrouillage >= 15 min', 'LockoutDuration', 'ge', 15, 15, 'medium'),
        ('057', 'Compte Invite desactive', 'EnableGuestAccount', 'eq', 0, 0, 'high'),
        ('058', 'Pas de stockage reversible des mots de passe', 'ClearTextPassword', 'eq', 0, 0, 'high'),
        ('059', 'Pas de resolution anonyme SID/nom', 'LSAAnonymousNameLookup', 'eq', 0, 0, 'medium')):
    RULES.append(R(id='WIN-' + sid, title=title, sev=sev, cat='Authentification', os=['win'], type='secpol',
                   key=key, op=op, exp=exp, fix=fix, note=POLN))

# --- Windows : strategie d'audit (GUID => independant de la langue)
AUD = (('060', 'Audit : validation des identifiants', '{0CCE923F-69AE-11D9-BED3-505054503030}', 'sf', 'medium'),
       ('061', 'Audit : ouverture de session', '{0CCE9215-69AE-11D9-BED3-505054503030}', 'sf', 'medium'),
       ('062', 'Audit : verrouillage de compte', '{0CCE9217-69AE-11D9-BED3-505054503030}', 'f', 'medium'),
       ('063', 'Audit : gestion des comptes utilisateurs', '{0CCE9235-69AE-11D9-BED3-505054503030}', 'sf', 'medium'),
       ('064', 'Audit : gestion des groupes de securite', '{0CCE9237-69AE-11D9-BED3-505054503030}', 's', 'medium'),
       ('065', 'Audit : creation de processus', '{0CCE922B-69AE-11D9-BED3-505054503030}', 's', 'medium'))
for sid, title, guid, ex, sev in AUD:
    RULES.append(R(id='WIN-' + sid, title=title, sev=sev, cat='Journalisation', os=['win'], type='auditpol',
                   guid=guid, op='superset', exp=ex, fix=ex))

# --- Linux (RHEL 7/8/9) : sysctl
RH = ['rhel']
for key, op, exp, fix, sev, imp in (
        ('net.ipv4.conf.all.accept_redirects', 'eq', 0, 0, 'medium', 'safe'),
        ('net.ipv4.conf.default.accept_redirects', 'eq', 0, 0, 'medium', 'safe'),
        ('net.ipv4.conf.all.send_redirects', 'eq', 0, 0, 'medium', 'safe'),
        ('net.ipv4.conf.all.accept_source_route', 'eq', 0, 0, 'medium', 'safe'),
        ('net.ipv4.conf.default.accept_source_route', 'eq', 0, 0, 'medium', 'safe'),
        ('net.ipv4.conf.all.rp_filter', 'ge', 1, 1, 'medium', 'impactful'),
        ('net.ipv4.conf.all.log_martians', 'eq', 1, 1, 'low', 'safe'),
        ('net.ipv4.icmp_echo_ignore_broadcasts', 'eq', 1, 1, 'low', 'safe'),
        ('net.ipv4.tcp_syncookies', 'eq', 1, 1, 'medium', 'safe'),
        ('kernel.randomize_va_space', 'eq', 2, 2, 'high', 'safe'),
        ('fs.suid_dumpable', 'eq', 0, 0, 'medium', 'safe'),
        ('kernel.dmesg_restrict', 'eq', 1, 1, 'low', 'safe'),
        ('kernel.kptr_restrict', 'ge', 1, 2, 'medium', 'safe')):
    RULES.append(R(id='LNX-S-' + key.split('.', 1)[1].replace('.', '-')[:28].upper(), title='sysctl %s %s %s' % (key, {'eq': '=', 'ge': '>='}[op], exp),
                   sev=sev, cat='Noyau/Reseau', os=RH, type='sysctl', key=key, op=op, exp=exp, fix=fix, impact=imp,
                   note='Verifier le routage asymetrique/multi-homing avant activation.' if 'rp_filter' in key else ''))

# --- Linux : SSH
SSH = (('PermitRootLogin', 'eq', 'no', 'no', 'high', 'impactful'), ('PermitEmptyPasswords', 'eq', 'no', 'no', 'critical', 'safe'),
       ('X11Forwarding', 'eq', 'no', 'no', 'low', 'safe'), ('MaxAuthTries', 'range', [1, 4], 4, 'medium', 'safe'),
       ('ClientAliveInterval', 'range', [1, 300], 300, 'medium', 'safe'), ('ClientAliveCountMax', 'range', [1, 3], 3, 'low', 'safe'),
       ('LoginGraceTime', 'range', [1, 60], 60, 'low', 'safe'), ('HostbasedAuthentication', 'eq', 'no', 'no', 'high', 'safe'),
       ('IgnoreRhosts', 'eq', 'yes', 'yes', 'medium', 'safe'), ('PermitUserEnvironment', 'eq', 'no', 'no', 'medium', 'safe'),
       ('LogLevel', 'in', ['info', 'verbose'], 'INFO', 'low', 'safe'), ('Banner', 'ne', 'none', '/etc/issue.net', 'low', 'safe'))
for key, op, exp, fix, sev, imp in SSH:
    RULES.append(R(id='LNX-SSH-' + key.upper()[:24], title='sshd : %s' % key, sev=sev, cat='SSH', os=RH, type='sshd',
                   key=key, op=op, exp=exp, fix=fix, impact=imp,
                   note='Verifier qu\'un acces administrateur nominatif + sudo existe avant d\'interdire root.' if key == 'PermitRootLogin' else ''))
RULES.append(R(id='LNX-SSH-CIPHERS', title='sshd : pas de chiffrements faibles (CBC/3DES/arcfour)', sev='medium', cat='SSH', os=RH, type='sshd',
               key='Ciphers', op='notcontains', exp=['cbc', 'arcfour', '3des'], fix=None,
               manual='Definir Ciphers/MACs/KexAlgorithms via la crypto-policy (update-crypto-policies --set DEFAULT|FUTURE) sur RHEL 8/9, ou manuellement sur RHEL 7.'))
RULES.append(R(id='LNX-SSH-MACS', title='sshd : pas de MAC faibles (md5, -96)', sev='medium', cat='SSH', os=RH, type='sshd',
               key='MACs', op='notcontains', exp=['md5', '-96'], fix=None,
               manual='Restreindre les MACs aux variantes -etm / sha2.'))

# --- Linux : permissions de fichiers
for path, mx, sev in (('/etc/passwd', 0o644, 'medium'), ('/etc/group', 0o644, 'medium'), ('/etc/shadow', 0o000, 'high'),
                      ('/etc/gshadow', 0o000, 'high'), ('/etc/ssh/sshd_config', 0o600, 'medium'), ('/etc/crontab', 0o600, 'low'),
                      ('/boot/grub2/grub.cfg', 0o600, 'medium')):
    RULES.append(R(id='LNX-F-' + path.strip('/').replace('/', '-').upper()[:26], title='Permissions %s <= %s' % (path, oct(mx).replace('0o', '0')),
                   sev=sev, cat='Fichiers', os=RH, type='file', path=path, max=mx, owner='root'))

# --- Linux : services
for unit in ('telnet.socket', 'rsh.socket', 'tftp.socket', 'ypserv.service', 'avahi-daemon.service', 'vsftpd.service'):
    RULES.append(R(id='LNX-SVC-' + unit.split('.')[0].upper(), title='Service %s desactive' % unit, sev='high' if 'telnet' in unit or 'rsh' in unit else 'medium',
                   cat='Services', os=RH, type='lsvc', unit=unit, mode='off', op='in', exp=['disabled', 'masked', 'absent', 'static', 'indirect'], fix='off'))
for unit, sev in (('auditd.service', 'high'), ('firewalld.service', 'high'), ('chronyd.service', 'medium'), ('rsyslog.service', 'medium')):
    RULES.append(R(id='LNX-SVC-' + unit.split('.')[0].upper(), title='Service %s actif' % unit, sev=sev, cat='Services', os=RH, type='lsvc',
                   unit=unit, mode='on', op='eq', exp='enabled+running', fix='on', impact='impactful' if 'firewalld' in unit else 'safe',
                   note='Verifier les regles avant d\'activer le pare-feu (risque de coupure).' if 'firewalld' in unit else ''))

# --- Linux : modules noyau, paquets, SELinux, authentification
for m in ('cramfs', 'udf', 'dccp', 'sctp', 'tipc', 'rds'):
    RULES.append(R(id='LNX-MOD-' + m.upper(), title='Module noyau %s bloque' % m, sev='low', cat='Noyau/Reseau', os=RH, type='mod', mod=m,
                   op='in', exp=['blocked', 'absent'], fix='block'))
for p in ('telnet', 'rsh', 'ypbind', 'tftp', 'xinetd'):
    RULES.append(R(id='LNX-PKG-' + p.upper(), title='Paquet %s absent' % p, sev='medium', cat='Services', os=RH, type='pkg', pkg=p,
                   op='in', exp=['absent'], fix='remove', impact='impactful', note='Suppression de paquet : non reversible automatiquement.'))
RULES.append(R(id='LNX-SELINUX', title='SELinux en mode enforcing', sev='high', cat='Systeme', os=RH, type='selinux', op='eq', exp='enforcing', fix='enforcing',
               impact='impactful', note='Passer en enforcing peut bloquer des applications non etiquetees ; tester en permissive + audit2why d\'abord.'))
LD = '/etc/login.defs'
for key, op, exp, fix, sev, imp in (('PASS_MAX_DAYS', 'range', [1, 365], 365, 'medium', 'impactful'), ('PASS_MIN_DAYS', 'ge', 1, 1, 'low', 'safe'),
                                    ('PASS_WARN_AGE', 'ge', 7, 7, 'low', 'safe'), ('ENCRYPT_METHOD', 'eq', 'SHA512', 'SHA512', 'medium', 'safe'),
                                    ('UMASK', 'in', ['027', '077'], '027', 'medium', 'impactful')):
    RULES.append(R(id='LNX-LD-' + key, title='login.defs : %s' % key, sev=sev, cat='Authentification', os=RH, type='kv', path=LD, key=key,
                   op=op, exp=exp, fix=fix, impact=imp, note='Ne s\'applique qu\'aux nouveaux comptes (utiliser chage pour les existants).' if key.startswith('PASS') else ''))
RULES.append(R(id='LNX-PWQ-MINLEN', title='pwquality : longueur minimale >= 14', sev='high', cat='Authentification', os=RH, type='kv',
               path='/etc/security/pwquality.conf', key='minlen', sep=' = ', op='ge', exp=14, fix=14))
RULES.append(R(id='LNX-PWQ-MINCLASS', title='pwquality : au moins 3 classes de caracteres', sev='medium', cat='Authentification', os=RH, type='kv',
               path='/etc/security/pwquality.conf', key='minclass', sep=' = ', op='ge', exp=3, fix=3))
RULES.append(R(id='LNX-PKG-GPGCHECK', title='Gestionnaire de paquets : gpgcheck=1', sev='high', cat='Systeme', os=RH, type='kv',
               path=['/etc/dnf/dnf.conf', '/etc/yum.conf'], key='gpgcheck', sep='=', op='eq', exp=1, fix=1))
RULES.append(R(id='LNX-EMPTYPW', title='Aucun compte sans mot de passe', sev='critical', cat='Authentification', os=RH, type='func', fn='lx_empty_pw',
               manual='Verrouiller (passwd -l) ou definir un mot de passe pour chaque compte liste.'))
RULES.append(R(id='LNX-UID0', title='Un seul compte UID 0 (root)', sev='critical', cat='Authentification', os=RH, type='func', fn='lx_uid0',
               manual='Supprimer ou renumeroter les comptes UID 0 supplementaires.'))
RULES.append(R(id='LNX-NOPASSWD', title='sudo : pas de NOPASSWD', sev='medium', cat='Authentification', os=RH, type='func', fn='lx_nopasswd',
               manual='Retirer les entrees NOPASSWD des fichiers sudoers (visudo).'))


# ---------------------------------------------------------------- evaluation
# =============================================================== v2 : couverture etendue
RULES[:] = [r for r in RULES if r['id'] not in ('WIN-018', 'WIN-019', 'WIN-020', 'LNX-SVC-CHRONYD')]
for _r in RULES:
    if _r['id'] in ('WIN-014', 'WIN-015'):
        _r['needs'] = ['rdp']
WINC = ['winclient']
TS = POL + r'\Windows NT\Terminal Services'
TCP = r'HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'
WL = r'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
DEF = POL + r'\Windows Defender'
SCH = r'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'
SMBS = r'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'

# --- Windows : registre (reseau, authentification, acces distant, journalisation, antimalware, TLS)
reg('WIN-070', 'Sessions nulles anonymes restreintes', 'medium', 'Reseau', SMBS, 'RestrictNullSessAccess', 'eq', 1, 1, absent_ok=True)
reg('WIN-071', 'Client LDAP : signature negociee ou requise', 'medium', 'Authentification', r'HKLM\SYSTEM\CurrentControlSet\Services\LDAP', 'LDAPClientIntegrity', 'ge', 1, 1, absent_ok=True)
reg('WIN-072', 'Identifiants reseau non stockes (DisableDomainCreds)', 'medium', 'Authentification', LSA, 'DisableDomainCreds', 'eq', 1, 1, impact='impactful', level=2)
reg('WIN-073', '"Tout le monde" n\'inclut pas les anonymes', 'medium', 'Authentification', LSA, 'EveryoneIncludesAnonymous', 'eq', 0, 0, absent_ok=True)
reg('WIN-074', 'Compte Invite reseau (ForceGuest) desactive', 'high', 'Authentification', LSA, 'ForceGuest', 'eq', 0, 0, absent_ok=True)
reg('WIN-075', 'Mots de passe vides limites a la console', 'medium', 'Authentification', LSA, 'LimitBlankPasswordUse', 'eq', 1, 1, absent_ok=True)
reg('WIN-076', 'Audit avance prioritaire sur l\'audit herite', 'medium', 'Journalisation', LSA, 'SCENoApplyLegacyAuditPolicy', 'eq', 1, 1)
reg('WIN-077', 'NTLM client : session 128 bits + NTLMv2', 'medium', 'Authentification', LSA + r'\MSV1_0', 'NTLMMinClientSec', 'eq', 537395200, 537395200, impact='impactful', level=2)
reg('WIN-078', 'NTLM serveur : session 128 bits + NTLMv2', 'medium', 'Authentification', LSA + r'\MSV1_0', 'NTLMMinServerSec', 'eq', 537395200, 537395200, impact='impactful', level=2)
reg('WIN-079', 'Filtrage UAC des comptes locaux a distance (pass-the-hash)', 'high', 'Authentification', SYS, 'LocalAccountTokenFilterPolicy', 'eq', 0, 0, absent_ok=True)
reg('WIN-080', 'UAC : invite sur le bureau securise', 'medium', 'Systeme', SYS, 'PromptOnSecureDesktop', 'eq', 1, 1, absent_ok=True)
reg('WIN-083', 'Ouverture de session automatique desactivee', 'high', 'Authentification', WL, 'AutoAdminLogon', 'in', ['0'], '0', rtype='sz', absent_ok=True)
RULES.append(R(id='WIN-084', title='Aucun mot de passe d\'ouverture automatique stocke (DefaultPassword)', sev='high', cat='Authentification', os=['win'], type='reg',
               key=WL, name='DefaultPassword', op='absent', exp=None, fix=None, secret=True,
               manual='Supprimer la valeur DefaultPassword de la cle Winlogon et utiliser une methode d\'ouverture de session sans secret en clair.'))
reg('WIN-085', 'RDP : couche de securite TLS', 'high', 'Acces distant', TS, 'SecurityLayer', 'eq', 2, 2, needs=['rdp'])
reg('WIN-086', 'RDP : mot de passe demande a la connexion', 'medium', 'Acces distant', TS, 'fPromptForPassword', 'eq', 1, 1, needs=['rdp'])
reg('WIN-087', 'RDP : trafic RPC chiffre', 'medium', 'Acces distant', TS, 'fEncryptRPCTraffic', 'eq', 1, 1, needs=['rdp'])
reg('WIN-088', 'RDP : deconnexion des sessions inactives (<= 15 min)', 'medium', 'Acces distant', TS, 'MaxIdleTime', 'range', [1, 900000], 900000, needs=['rdp'], level=2, impact='impactful')
reg('WIN-089', 'RDP : redirection des lecteurs desactivee', 'low', 'Acces distant', TS, 'fDisableCdm', 'eq', 1, 1, needs=['rdp'], level=2, impact='impactful')
reg('WIN-090', 'Lecture automatique desactivee (NoAutorun)', 'medium', 'Systeme', r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'NoAutorun', 'eq', 1, 1)
reg('WIN-091', 'SmartScreen active', 'medium', 'Antimalware', POL + r'\Windows\System', 'EnableSmartScreen', 'eq', 1, 1, os=WINC)
reg('WIN-092', 'Defender : protection non desactivee par strategie', 'high', 'Antimalware', DEF, 'DisableAntiSpyware', 'eq', 0, 0, absent_ok=True,
    note='Peut etre volontairement a 1 si un antivirus tiers est deploye.', conf='medium')
reg('WIN-093', 'Defender : surveillance temps reel active', 'high', 'Antimalware', DEF + r'\Real-Time Protection', 'DisableRealtimeMonitoring', 'eq', 0, 0, absent_ok=True)
reg('WIN-094', 'Defender : protection reseau active', 'medium', 'Antimalware', DEF + r'\Windows Defender Exploit Guard\Network Protection', 'EnableNetworkProtection', 'eq', 1, 1,
    impact='impactful', level=2)
reg('WIN-095', 'Defender : protection anti-alteration (Tamper Protection)', 'medium', 'Antimalware', r'HKLM\SOFTWARE\Microsoft\Windows Defender\Features', 'TamperProtection', 'eq', 5, None,
    os=WINC, manual='Activer la protection anti-alteration via Intune / portail Microsoft Defender (non modifiable localement).', conf='medium')
reg('WIN-096', 'Journal Application >= 32 Mo', 'low', 'Journalisation', POL + r'\Windows\EventLog\Application', 'MaxSize', 'ge', 32768, 32768)
reg('WIN-097', 'Journal Systeme >= 32 Mo', 'low', 'Journalisation', POL + r'\Windows\EventLog\System', 'MaxSize', 'ge', 32768, 32768)
reg('WIN-098', 'Audit : ligne de commande des processus journalisee', 'medium', 'Journalisation', SYS + r'\Audit', 'ProcessCreationIncludeCmdLine_Enabled', 'eq', 1, 1)
reg('WIN-099', 'PowerShell : journalisation des modules', 'low', 'Journalisation', POL + r'\Windows\PowerShell\ModuleLogging', 'EnableModuleLogging', 'eq', 1, 1, level=2)
reg('WIN-100', 'PowerShell : transcription activee', 'low', 'Journalisation', POL + r'\Windows\PowerShell\Transcription', 'EnableTranscripting', 'eq', 1, 1, level=2)
reg('WIN-101', 'Redirections ICMP ignorees', 'medium', 'Reseau', TCP, 'EnableICMPRedirect', 'eq', 0, 0)
reg('WIN-102', 'Routage par la source IPv4 desactive', 'medium', 'Reseau', TCP, 'DisableIPSourceRouting', 'eq', 2, 2)
reg('WIN-103', 'Routage par la source IPv6 desactive', 'medium', 'Reseau', r'HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters', 'DisableIPSourceRouting', 'eq', 2, 2)
reg('WIN-104', 'Pilotes d\'imprimante : installation reservee aux administrateurs', 'high', 'Systeme', POL + r'\Windows NT\Printers\PointAndPrint', 'RestrictDriverInstallationToAdministrators', 'eq', 1, 1)
reg('WIN-105', 'Recherche DLL securisee (SafeDllSearchMode)', 'low', 'Systeme', r'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager', 'SafeDllSearchMode', 'eq', 1, 1, absent_ok=True)
reg('WIN-106', 'Protection des objets noyau (ProtectionMode)', 'medium', 'Systeme', r'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager', 'ProtectionMode', 'eq', 1, 1, absent_ok=True)
reg('WIN-107', 'mDNS desactive', 'low', 'Reseau', POL + r'\Windows NT\DNSClient', 'EnableMDNS', 'eq', 0, 0, level=2)
reg('WIN-109', 'NetBIOS : pas de liberation de nom sur demande', 'low', 'Reseau', r'HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters', 'NoNameReleaseOnDemand', 'eq', 1, 1)
reg('WIN-114', 'Pas d\'enumeration des comptes admin a l\'elevation', 'low', 'Systeme', POL + r'\Windows\CredUI', 'EnumerateAdministrators', 'eq', 0, 0, absent_ok=True)
reg('WIN-117', 'SSL 3.0 desactive (serveur)', 'high', 'Chiffrement', SCH + r'\SSL 3.0\Server', 'Enabled', 'eq', 0, 0, absent_ok=True)
reg('WIN-118', 'TLS 1.0 desactive (serveur)', 'medium', 'Chiffrement', SCH + r'\TLS 1.0\Server', 'Enabled', 'eq', 0, 0, impact='impactful', level=2,
    note='Verifier la compatibilite des clients/applications anciens avant desactivation.')
reg('WIN-119', 'TLS 1.1 desactive (serveur)', 'medium', 'Chiffrement', SCH + r'\TLS 1.1\Server', 'Enabled', 'eq', 0, 0, impact='impactful', level=2)

# --- Windows : droits utilisateur (Privilege Rights)
ADM = ['S-1-5-32-544']
for sid_, key, exp, sev, imp, lbl in (('120', 'SeDebugPrivilege', ADM, 'high', 'impactful', 'Deboguer des programmes'), ('121', 'SeTcbPrivilege', [], 'high', 'safe', 'Agir en tant que partie du systeme d\'exploitation'),
                                      ('122', 'SeCreateTokenPrivilege', [], 'high', 'safe', 'Creer un objet jeton'), ('123', 'SeLoadDriverPrivilege', ADM, 'medium', 'impactful', 'Charger des pilotes'),
                                      ('124', 'SeTakeOwnershipPrivilege', ADM, 'medium', 'safe', 'Prendre possession de fichiers'), ('125', 'SeTrustedCredManAccessPrivilege', [], 'medium', 'safe', 'Acceder au gestionnaire d\'identifiants'),
                                      ('126', 'SeRemoteShutdownPrivilege', ADM, 'low', 'safe', 'Arret a distance')):
    RULES.append(R(id='WIN-' + sid_, title='Droit "%s" restreint (%s)' % (lbl, 'administrateurs' if exp else 'personne'), sev=sev, cat='Comptes', os=['win'], type='secpriv',
                   key=key, op='seteq', exp=exp, fix=exp, impact=imp, note='Verifier les comptes de service/agents (sauvegarde, EDR) avant restriction.' if imp == 'impactful' else ''))
RULES.append(R(id='WIN-127', title='Invites interdits d\'ouverture de session reseau', sev='medium', cat='Comptes', os=['win'], type='secpriv', key='SeDenyNetworkLogonRight',
               op='contains', exp=['S-1-5-32-546'], fix=['S-1-5-32-546']))
RULES.append(R(id='WIN-128', title='Invites interdits d\'ouverture de session Bureau a distance', sev='low', cat='Comptes', os=['win'], type='secpriv', key='SeDenyRemoteInteractiveLogonRight',
               op='contains', exp=['S-1-5-32-546'], fix=['S-1-5-32-546']))
RULES.append(R(id='WIN-129', title='Verrouillage : delai de reinitialisation du compteur >= 15 min', sev='medium', cat='Authentification', os=['win'], type='secpol',
               key='ResetLockoutCount', op='ge', exp=15, fix=15, note=POLN))

# --- Windows : pare-feu (etat reel), fonctionnalites obsoletes, services
for pid_, prof_ in (('018', 'Domain'), ('019', 'Private'), ('020', 'Public')):
    RULES.append(R(id='WIN-' + pid_, title='Pare-feu Windows actif (profil %s)' % prof_, sev='high', cat='Reseau', os=['win'], type='fw', profile=prof_, op='eq', exp=1, fix=1,
                   impact='impactful', note='Activer le pare-feu peut couper des flux non declares : valider les regles entrantes necessaires.'))
for pid_, prof_ in (('141', 'Domain'), ('142', 'Private'), ('143', 'Public')):
    RULES.append(R(id='WIN-' + pid_, title='Pare-feu : flux entrant bloque par defaut (%s)' % prof_, sev='high', cat='Reseau', os=['win'], type='fw', profile=prof_, prop='In', op='eq', exp='block',
                   fix='block', impact='impactful', level=2, note='Tester sur un pilote : bloquer le flux entrant par defaut exige des regles explicites pour les services exposes.'))
for fid, title, cl, sv, sev, imp in (('144', 'Fonctionnalite SMB1 retiree', 'SMB1Protocol', 'FS-SMB1', 'critical', 'safe'),
                                      ('145', 'PowerShell 2.0 retire (contournement de la journalisation)', 'MicrosoftWindowsPowerShellV2Root', 'PowerShell-V2', 'medium', 'safe'),
                                      ('146', 'Client Telnet retire', 'TelnetClient', 'Telnet-Client', 'medium', 'safe'),
                                      ('147', 'Client TFTP retire', 'TFTP', 'TFTP-Client', 'low', 'safe')):
    RULES.append(R(id='WIN-' + fid, title=title, sev=sev, cat='Services', os=['win'], type='winfeat', client=cl, server=sv, op='in', exp=['disabled', 'absent'], fix='disable', impact=imp,
                   note='Un redemarrage peut etre necessaire.'))
for sid_, svc, sev, os_, imp, title in (('150', 'TlntSvr', 'high', ['win'], 'safe', 'Service Telnet'), ('151', 'SNMP', 'medium', ['win'], 'impactful', 'Service SNMP'),
                                         ('152', 'RpcLocator', 'low', ['win'], 'safe', 'Localisateur RPC'), ('153', 'RemoteAccess', 'medium', ['win'], 'impactful', 'Routage et acces distant'),
                                         ('154', 'WebClient', 'medium', ['win'], 'impactful', 'Client WebDAV (relais NTLM)'), ('155', 'FTPSVC', 'medium', ['win'], 'impactful', 'Serveur FTP'),
                                         ('156', 'icssvc', 'low', WINC, 'safe', 'Point d\'acces mobile'), ('157', 'XblAuthManager', 'low', WINC, 'safe', 'Xbox Live Auth Manager'),
                                         ('158', 'XblGameSave', 'low', WINC, 'safe', 'Xbox Live Game Save'), ('159', 'XboxNetApiSvc', 'low', WINC, 'safe', 'Xbox Live Networking'),
                                         ('160', 'lltdsvc', 'low', ['win'], 'safe', 'Decouverte topologie (LLTD)'), ('161', 'SharedAccess', 'low', ['win'], 'safe', 'Partage de connexion Internet'),
                                         ('162', 'WMPNetworkSvc', 'low', ['win'], 'safe', 'Partage reseau Windows Media Player'), ('163', 'MSiSCSI', 'low', ['win'], 'impactful', 'Initiateur iSCSI')):
    RULES.append(R(id='WIN-' + sid_, title='%s (%s) desactive' % (title, svc), sev=sev, cat='Services', os=os_, type='wsvc', key=r'HKLM\SYSTEM\CurrentControlSet\Services\%s' % svc,
                   name='Start', svc=svc, op='eq', exp=4, fix=4, absent_ok=True, impact=imp, note='Verifier qu\'aucune application ne depend de ce service.' if imp == 'impactful' else ''))

# --- Windows : audit avance (complements)
for sid_, title, guid, ex, sev, os_ in (
        ('066', 'Audit : changement d\'etat de securite', '{0CCE9210-69AE-11D9-BED3-505054503030}', 's', 'medium', ['win']),
        ('067', 'Audit : extension du systeme de securite', '{0CCE9211-69AE-11D9-BED3-505054503030}', 's', 'medium', ['win']),
        ('068', 'Audit : integrite du systeme', '{0CCE9212-69AE-11D9-BED3-505054503030}', 'sf', 'medium', ['win']),
        ('069', 'Audit : fermeture de session', '{0CCE9216-69AE-11D9-BED3-505054503030}', 's', 'low', ['win']),
        ('110', 'Audit : ouverture de session speciale', '{0CCE921B-69AE-11D9-BED3-505054503030}', 's', 'medium', ['win']),
        ('111', 'Audit : autres evenements d\'ouverture/fermeture de session', '{0CCE921C-69AE-11D9-BED3-505054503030}', 'sf', 'low', ['win']),
        ('112', 'Audit : appartenance aux groupes', '{0CCE9249-69AE-11D9-BED3-505054503030}', 's', 'low', ['win']),
        ('113', 'Audit : gestion des comptes ordinateur', '{0CCE9236-69AE-11D9-BED3-505054503030}', 's', 'low', ['win']),
        ('115', 'Audit : modification de la strategie d\'audit', '{0CCE922F-69AE-11D9-BED3-505054503030}', 's', 'medium', ['win']),
        ('116', 'Audit : modification de la strategie d\'authentification', '{0CCE9230-69AE-11D9-BED3-505054503030}', 's', 'medium', ['win']),
        ('170', 'Audit : modification de la strategie d\'autorisation', '{0CCE9231-69AE-11D9-BED3-505054503030}', 's', 'low', ['win']),
        ('171', 'Audit : regles du pare-feu (MPSSVC)', '{0CCE9232-69AE-11D9-BED3-505054503030}', 'sf', 'low', ['win']),
        ('172', 'Audit : utilisation de privileges sensibles', '{0CCE9228-69AE-11D9-BED3-505054503030}', 'sf', 'medium', ['win']),
        ('173', 'Audit : peripheriques de stockage amovibles', '{0CCE9245-69AE-11D9-BED3-505054503030}', 'sf', 'low', WINC),
        ('174', 'Audit : partages de fichiers', '{0CCE9224-69AE-11D9-BED3-505054503030}', 'sf', 'low', ['win'])):
    RULES.append(R(id='WIN-' + sid_, title=title, sev=sev, cat='Journalisation', os=os_, type='auditpol', guid=guid, op='superset', exp=ex, fix=ex, level=1 if sev != 'low' else 2))

# --- Windows : controles d'etat (PowerShell / registre)
for sid_, title, sev, cat, fn, os_, lvl, conf, man in (
        ('130', 'Defender : temps reel actif et signatures a jour (<= 7 j)', 'high', 'Antimalware', 'win_defender', ['win'], 1, 'medium',
         'Activer Defender ou verifier l\'antivirus tiers ; mettre a jour les signatures.'),
        ('131', 'BitLocker : volume systeme protege', 'medium', 'Chiffrement', 'win_bitlocker', WINC, 1, 'medium', 'Activer BitLocker (TPM + code PIN pour un niveau eleve) et sauvegarder les cles dans AD/Entra.'),
        ('132', 'Demarrage securise (Secure Boot) actif', 'medium', 'Systeme', 'win_secureboot', WINC, 2, 'high', 'Activer Secure Boot dans le micrologiciel UEFI.'),
        ('133', 'DEP (prevention d\'execution) en mode OptOut/AlwaysOn', 'medium', 'Systeme', 'win_dep', ['win'], 1, 'high', 'bcdedit /set {current} nx OptOut (redemarrage requis).'),
        ('134', 'Administrateurs locaux limites (<= 4)', 'medium', 'Comptes', 'win_local_admins', ['win'], 1, 'medium', 'Retirer les membres superflus ; utiliser des groupes dedies et LAPS.'),
        ('135', 'Compte Administrateur integre desactive', 'medium', 'Comptes', 'win_builtin_admin', ['win'], 1, 'medium',
         'Desactiver le compte, ou le gerer avec LAPS et le renommer ; surveiller toute utilisation.'),
        ('136', 'Aucun compte actif sans mot de passe obligatoire', 'high', 'Comptes', 'win_acc_nopwd', ['win'], 1, 'high', 'Exiger un mot de passe pour chaque compte actif (Set-LocalUser / net user).'),
        ('137', 'Mots de passe locaux avec expiration', 'low', 'Comptes', 'win_acc_noexpire', ['win'], 2, 'high', 'Activer l\'expiration ou migrer vers des comptes geres (gMSA/LAPS).'),
        ('138', 'Aucun chemin de service non cite (elevation de privileges)', 'high', 'Systeme', 'win_unquoted', ['win'], 1, 'high',
         'Entourer de guillemets la valeur ImagePath des services listes (HKLM\\SYSTEM\\CurrentControlSet\\Services\\<nom>).'),
        ('139', 'Inventaire des ports en ecoute / ports legacy', 'high', 'Exposition', 'win_listening', ['win'], 1, 'medium', 'Desactiver les services legacy exposes ou les filtrer par pare-feu.')):
    RULES.append(R(id='WIN-' + sid_, title=title, sev=sev, cat=cat, os=os_, type='func', fn=fn, level=lvl, conf=conf, manual=man))

# --- Linux : sysctl complementaires
for key, op, exp, fix, sev, imp, lvl in (
        ('net.ipv4.conf.default.send_redirects', 'eq', 0, 0, 'medium', 'safe', 1), ('net.ipv4.conf.all.secure_redirects', 'eq', 0, 0, 'low', 'safe', 1),
        ('net.ipv4.conf.default.secure_redirects', 'eq', 0, 0, 'low', 'safe', 1), ('net.ipv4.conf.default.log_martians', 'eq', 1, 1, 'low', 'safe', 1),
        ('net.ipv4.conf.default.rp_filter', 'ge', 1, 1, 'medium', 'impactful', 1), ('net.ipv4.icmp_ignore_bogus_error_responses', 'eq', 1, 1, 'low', 'safe', 1),
        ('net.ipv6.conf.all.accept_redirects', 'eq', 0, 0, 'medium', 'safe', 1), ('net.ipv6.conf.default.accept_redirects', 'eq', 0, 0, 'medium', 'safe', 1),
        ('net.ipv6.conf.all.accept_source_route', 'eq', 0, 0, 'medium', 'safe', 1), ('net.ipv6.conf.default.accept_source_route', 'eq', 0, 0, 'medium', 'safe', 1),
        ('net.ipv6.conf.all.accept_ra', 'eq', 0, 0, 'low', 'impactful', 2), ('fs.protected_hardlinks', 'eq', 1, 1, 'medium', 'safe', 1),
        ('fs.protected_symlinks', 'eq', 1, 1, 'medium', 'safe', 1), ('fs.protected_regular', 'ge', 1, 2, 'low', 'safe', 2), ('fs.protected_fifos', 'ge', 1, 2, 'low', 'safe', 2),
        ('kernel.yama.ptrace_scope', 'ge', 1, 1, 'medium', 'impactful', 1), ('kernel.unprivileged_bpf_disabled', 'ge', 1, 1, 'medium', 'safe', 1),
        ('net.core.bpf_jit_harden', 'eq', 2, 2, 'medium', 'safe', 2), ('kernel.kexec_load_disabled', 'eq', 1, 1, 'low', 'impactful', 2),
        ('kernel.sysrq', 'eq', 0, 0, 'low', 'impactful', 2), ('kernel.perf_event_paranoid', 'ge', 2, 2, 'low', 'impactful', 2), ('vm.mmap_min_addr', 'ge', 65536, 65536, 'low', 'safe', 2),
        ('net.ipv4.ip_forward', 'eq', 0, 0, 'medium', 'impactful', 1)):
    RULES.append(R(id='LNX-S-' + key.split('.', 1)[1].replace('.', '-').upper(), title='sysctl %s %s %s' % (key, {'eq': '=', 'ge': '>='}[op], exp), sev=sev, cat='Noyau/Reseau', os=RH,
                   type='sysctl', key=key, op=op, exp=exp, fix=fix, impact=imp, level=lvl,
                   skip_if=['container_host'] if key == 'net.ipv4.ip_forward' else [],
                   note={'net.ipv4.ip_forward': 'Ignore sur un hote de conteneurs (le transfert IP est requis).', 'kernel.kexec_load_disabled': 'Peut empecher kdump de recharger le noyau de capture.'}.get(key, '')))
RULES.append(R(id='LNX-FIPS', title='Mode FIPS 140 actif (crypto.fips_enabled)', sev='low', cat='Chiffrement', os=RH, type='sysctl', key='crypto.fips_enabled', op='eq', exp=1, fix=None, level=2,
               manual='RHEL 8/9 : fips-mode-setup --enable puis redemarrage ; RHEL 7 : installer dracut-fips et ajouter fips=1 au noyau. Verifier la compatibilite applicative.'))
RULES.append(R(id='LNX-CRYPTO-POLICY', title='Politique cryptographique systeme : ni LEGACY ni SHA1', sev='medium', cat='Chiffrement', os=['rhel8', 'rhel9'], type='func', fn='lx_crypto_policy',
               manual='update-crypto-policies --set DEFAULT (ou FUTURE) puis redemarrer les services concernes.'))

# --- Linux : SSH complementaires
for key, op, exp, fix, sev, imp, lvl in (
        ('AllowTcpForwarding', 'eq', 'no', 'no', 'medium', 'impactful', 2), ('MaxSessions', 'range', [1, 10], 10, 'low', 'safe', 1), ('PermitTunnel', 'eq', 'no', 'no', 'low', 'safe', 1),
        ('GatewayPorts', 'eq', 'no', 'no', 'low', 'safe', 1), ('UsePAM', 'eq', 'yes', 'yes', 'medium', 'safe', 1), ('StrictModes', 'eq', 'yes', 'yes', 'medium', 'safe', 1),
        ('AllowAgentForwarding', 'eq', 'no', 'no', 'low', 'impactful', 2), ('Compression', 'in', ['no', 'delayed'], 'no', 'low', 'safe', 1),
        ('PubkeyAuthentication', 'eq', 'yes', 'yes', 'medium', 'safe', 1), ('PasswordAuthentication', 'eq', 'no', 'no', 'high', 'impactful', 2),
        ('GSSAPIAuthentication', 'eq', 'no', 'no', 'low', 'impactful', 2), ('PrintLastLog', 'eq', 'yes', 'yes', 'low', 'safe', 2)):
    RULES.append(R(id='LNX-SSH-' + key.upper()[:24], title='sshd : %s' % key, sev=sev, cat='SSH', os=RH, type='sshd', key=key, op=op, exp=exp, fix=fix, impact=imp, level=lvl,
                   note='Verifier que des cles SSH sont deployees avant d\'interdire les mots de passe.' if key == 'PasswordAuthentication' else ''))
RULES.append(R(id='LNX-SSH-KEX', title='sshd : pas d\'echange de cles faible (DH group1/SHA1)', sev='medium', cat='SSH', os=RH, type='sshd', key='KexAlgorithms', op='notcontains',
               exp=['diffie-hellman-group1-sha1', 'diffie-hellman-group14-sha1', 'diffie-hellman-group-exchange-sha1'], fix=None,
               manual='Restreindre KexAlgorithms (curve25519, diffie-hellman-group16/18-sha512) ou appliquer la crypto-policy.'))

# --- Linux : permissions de fichiers
for path, mx, sev, lvl in (('/etc/sudoers', 0o440, 'medium', 1), ('/etc/passwd-', 0o644, 'low', 1), ('/etc/shadow-', 0o000, 'medium', 1), ('/etc/group-', 0o644, 'low', 1),
                           ('/etc/gshadow-', 0o000, 'medium', 1), ('/etc/issue', 0o644, 'low', 1), ('/etc/issue.net', 0o644, 'low', 1), ('/root', 0o700, 'medium', 1),
                           ('/var/log/secure', 0o600, 'medium', 1), ('/var/log/messages', 0o600, 'low', 1), ('/var/log/audit/audit.log', 0o600, 'medium', 1),
                           ('/etc/audit/auditd.conf', 0o640, 'low', 2), ('/etc/cron.d', 0o700, 'low', 2), ('/etc/cron.daily', 0o700, 'low', 2),
                           ('/etc/cron.hourly', 0o700, 'low', 2), ('/etc/cron.weekly', 0o700, 'low', 2), ('/etc/cron.monthly', 0o700, 'low', 2)):
    RULES.append(R(id='LNX-F-' + path.strip('/').replace('/', '-').upper()[:26], title='Permissions %s <= %s' % (path, oct(mx).replace('0o', '0')), sev=sev, cat='Fichiers', os=RH,
                   type='file', path=path, max=mx, owner='root', level=lvl))
RULES.append(R(id='LNX-F-SSHHOSTKEYS', title='Cles privees d\'hote SSH <= 0640 (proprietaire root)', sev='high', cat='Fichiers', os=RH, type='fileglob', globs=['/etc/ssh/ssh_host_*_key'], max=0o640,
               owner='root', fix='apply'))

# --- Linux : services, modules, paquets, SELinux
for unit, sev, imp in (('rpcbind.service', 'low', 'safe'), ('rpcbind.socket', 'low', 'safe'), ('nfs-server.service', 'medium', 'impactful'), ('cups.service', 'low', 'impactful'),
                       ('bluetooth.service', 'low', 'safe'), ('rsyncd.service', 'medium', 'impactful'), ('snmpd.service', 'medium', 'impactful'), ('autofs.service', 'low', 'impactful'),
                       ('smb.service', 'medium', 'impactful'), ('named.service', 'low', 'impactful'), ('dhcpd.service', 'low', 'impactful'), ('squid.service', 'low', 'impactful'),
                       ('ypbind.service', 'medium', 'safe')):
    RULES.append(R(id='LNX-SVC-' + unit.split('.')[0].upper() + ('-SOCKET' if unit.endswith('.socket') else ''), title='Service %s desactive' % unit, sev=sev, cat='Services', os=RH, type='lsvc', unit=unit,
                   mode='off', op='in', exp=['disabled', 'masked', 'absent', 'static', 'indirect'], fix='off', impact=imp,
                   note='Desactiver uniquement si le role du serveur ne l\'exige pas.' if imp == 'impactful' else ''))
RULES.append(R(id='LNX-SVC-CROND', title='Service crond.service actif', sev='low', cat='Services', os=RH, type='lsvc', unit='crond.service', mode='on', op='eq', exp='enabled+running', fix='on'))
for m, sev, imp, lvl in (('freevxfs', 'low', 'safe', 1), ('jffs2', 'low', 'safe', 1), ('hfs', 'low', 'safe', 1), ('hfsplus', 'low', 'safe', 1), ('usb-storage', 'medium', 'impactful', 2),
                         ('firewire-core', 'low', 'safe', 2), ('bluetooth', 'low', 'safe', 2)):
    RULES.append(R(id='LNX-MOD-' + m.upper().replace('-', '_'), title='Module noyau %s bloque' % m, sev=sev, cat='Noyau/Reseau', os=RH, type='mod', mod=m, op='in', exp=['blocked', 'absent'],
                   fix='block', impact=imp, level=lvl))
for p, sev in (('rsh-server', 'high'), ('talk', 'low'), ('talk-server', 'low'), ('telnet-server', 'high'), ('tftp-server', 'medium'), ('ypserv', 'medium'), ('sendmail', 'low'),
               ('prelink', 'low'), ('setroubleshoot', 'low'), ('mcstrans', 'low')):
    RULES.append(R(id='LNX-PKG-' + p.upper().replace('-', '_'), title='Paquet %s absent' % p, sev=sev, cat='Services', os=RH, type='pkg', pkg=p, op='in', exp=['absent'], fix='remove',
                   impact='impactful', note='Suppression de paquet : non reversible automatiquement.'))
for p, sev, man in (('audit', 'high', 'dnf/yum install audit puis activer auditd.'), ('aide', 'medium', 'dnf/yum install aide ; aide --init ; planifier un controle d\'integrite regulier.')):
    RULES.append(R(id='LNX-PKGREQ-' + p.upper(), title='Paquet %s installe' % p, sev=sev, cat='Journalisation' if p == 'audit' else 'Systeme', os=RH, type='pkg', pkg=p, op='in', exp=['installed'],
                   fix=None, manual=man))
RULES.append(R(id='LNX-SELINUX-CFG', title='SELinux : mode enforcing persistant (/etc/selinux/config)', sev='high', cat='Systeme', os=RH, type='kv', path='/etc/selinux/config', key='SELINUX',
               sep='=', op='eq', exp='enforcing', fix='enforcing', impact='impactful', note='Redemarrage conseille ; verifier l\'etiquetage des applications.'))
RULES.append(R(id='LNX-SELINUX-TYPE', title='SELinux : politique targeted ou mls', sev='medium', cat='Systeme', os=RH, type='kv', path='/etc/selinux/config', key='SELINUXTYPE', sep='=',
               op='in', exp=['targeted', 'mls'], fix='targeted', impact='impactful'))

# --- Linux : authentification, journalisation, configuration
for path, key, op, exp, fix, sev, sep, imp, os_, lvl in (
        ('/etc/default/useradd', 'INACTIVE', 'range', [1, 30], 30, 'low', '=', 'safe', RH, 1), ('/etc/security/pwquality.conf', 'maxrepeat', 'le', 3, 3, 'low', ' = ', 'safe', RH, 2),
        ('/etc/security/faillock.conf', 'deny', 'range', [1, 5], 5, 'medium', ' = ', 'impactful', ['rhel8', 'rhel9'], 1),
        ('/etc/security/faillock.conf', 'unlock_time', 'ge', 900, 900, 'medium', ' = ', 'impactful', ['rhel8', 'rhel9'], 1),
        ('/etc/rsyslog.conf', '$FileCreateMode', 'in', ['0640', '0600'], '0640', 'low', ' ', 'safe', RH, 1)):
    RULES.append(R(id='LNX-CFG-' + os.path.basename(path).split('.')[0].upper() + '-' + key.upper().lstrip('$'), title='%s : %s' % (os.path.basename(path), key), sev=sev,
                   cat='Authentification' if 'rsyslog' not in path else 'Journalisation', os=os_, type='kv', path=path, key=key, sep=sep, op=op, exp=exp, fix=fix, impact=imp, level=lvl))
RULES.append(R(id='LNX-AUDITRULES', title='auditd : regles de base chargees (identite, sudo, modules, horloge, montages)', sev='high', cat='Journalisation', os=RH, type='auditrules', fix='apply',
               note='Ajoute /etc/audit/rules.d/99-hardenguard.rules (sans verrouillage -e 2).'))
RULES.append(R(id='LNX-TMOUT', title='Delai d\'inactivite des shells (TMOUT <= 900 s)', sev='medium', cat='Systeme', os=RH, type='dropin', search=['/etc/profile', '/etc/bashrc', '/etc/profile.d/*.sh'],
               pattern=r'^\s*(?:readonly\s+|export\s+|declare\s+-[xr]+\s+)?TMOUT=([0-9]+)', minval=1, maxval=900, path='/etc/profile.d/hardenguard-tmout.sh',
               content='# HardenGuard\nreadonly TMOUT=900\nexport TMOUT\n', op='eq', exp='present', fix='apply', impact='impactful', level=2, note='Deconnecte les sessions shell inactives.'))
RULES.append(R(id='LNX-CORE-LIMIT', title='Core dumps interdits (limits : * hard core 0)', sev='medium', cat='Systeme', os=RH, type='dropin', search=['/etc/security/limits.conf', '/etc/security/limits.d/*.conf'],
               pattern=r'^\s*\*\s+hard\s+core\s+0\s*$', path='/etc/security/limits.d/99-hardenguard.conf', content='# HardenGuard\n* hard core 0\n', op='eq', exp='present', fix='apply'))
RULES.append(R(id='LNX-SUDO-USEPTY', title='sudo : use_pty active', sev='low', cat='Systeme', os=RH, type='dropin', search=['/etc/sudoers', '/etc/sudoers.d/*'],
               pattern=r'^\s*Defaults\s+.*\buse_pty\b', path='/etc/sudoers.d/99-hardenguard', content='# HardenGuard\nDefaults use_pty\n', mode=0o440, validate=['visudo', '-cf', '{path}'],
               op='eq', exp='present', fix='apply'))
for sid_, title, fn, sev, cat, os_, lvl, man, conf in (
        ('TIMESYNC', 'Synchronisation horaire active (chrony/ntp)', 'lx_timesync', 'medium', 'Systeme', RH, 1, 'Activer chronyd et configurer des sources NTP internes.', 'high'),
        ('GRUBPW', 'Chargeur d\'amorcage GRUB protege par mot de passe', 'lx_grub_pw', 'medium', 'Systeme', RH, 2, 'grub2-setpassword (RHEL 8/9) ou grub2-mkpasswd-pbkdf2 (RHEL 7).', 'medium'),
        ('FAILLOCK', 'Verrouillage de compte apres echecs (pam_faillock/tally2)', 'lx_faillock', 'high', 'Authentification', RH, 1, 'RHEL 8/9 : authselect enable-feature with-faillock ; RHEL 7 : configurer pam_faillock dans system-auth/password-auth.', 'high'),
        ('PWHISTORY', 'Historique des mots de passe >= 5 (remember)', 'lx_pwhistory', 'medium', 'Authentification', RH, 1, 'Configurer pam_pwhistory (remember=5) ou /etc/security/pwhistory.conf.', 'high'),
        ('HOMEPERM', 'Repertoires personnels <= 0750', 'lx_home_perms', 'medium', 'Fichiers', RH, 1, 'chmod g-w,o-rwx sur les repertoires listes.', 'high'),
        ('REPOGPG', 'Depots de paquets : verification GPG active', 'lx_repo_gpg', 'high', 'Systeme', RH, 1, 'Positionner gpgcheck=1 dans les depots listes et importer les cles.', 'high'),
        ('SYSSHELL', 'Comptes systeme sans shell de connexion', 'lx_system_shells', 'medium', 'Comptes', RH, 1, 'usermod -s /sbin/nologin <compte> pour chaque compte liste.', 'high'),
        ('REBOOT', 'Aucun redemarrage en attente apres mise a jour', 'lx_reboot', 'low', 'Patch', RH, 2, 'Planifier un redemarrage pour charger le noyau/bibliotheques a jour.', 'high'),
        ('LISTEN', 'Inventaire des ports en ecoute / ports legacy', 'lx_listening', 'high', 'Exposition', RH, 1, 'Desactiver les services legacy exposes ou les filtrer par pare-feu.', 'medium')):
    RULES.append(R(id='LNX-' + sid_, title=title, sev=sev, cat=cat, os=os_, type='func', fn=fn, level=lvl, manual=man, conf=conf))
for sid_, path, need, sev, opt, lvl in (('TMP', '/tmp', ['nodev', 'nosuid'], 'medium', False, 1), ('VARTMP', '/var/tmp', ['nodev', 'nosuid', 'noexec'], 'low', False, 2),
                                         ('DEVSHM', '/dev/shm', ['nodev', 'nosuid', 'noexec'], 'medium', False, 1), ('HOME', '/home', ['nodev'], 'low', True, 2)):
    RULES.append(R(id='LNX-MNT-' + sid_, title='Montage %s : options %s' % (path, ','.join(need)), sev=sev, cat='Fichiers', os=RH, type='func', fn='lx_mount', args={'path': path, 'need': need, 'optional': opt},
                   level=lvl, manual='Monter %s sur une partition/tmpfs dediee avec les options requises (/etc/fstab ou unite systemd tmp.mount).' % path))

# --- Controles approfondis (option --deep : parcours de systemes de fichiers, plus long)
DEEP_RULES = [
    R(id='LNX-D-WORLDWRITE', title='Aucun fichier modifiable par tous', sev='medium', cat='Fichiers', os=RH, type='func', fn='lx_ww_files', level=1, manual='chmod o-w sur les fichiers listes apres analyse.'),
    R(id='LNX-D-STICKY', title='Repertoires modifiables par tous : sticky bit present', sev='medium', cat='Fichiers', os=RH, type='func', fn='lx_ww_dirs', level=1, manual='chmod +t ou retirer l\'ecriture publique.'),
    R(id='LNX-D-UNOWNED', title='Aucun fichier sans proprietaire/groupe valide', sev='low', cat='Fichiers', os=RH, type='func', fn='lx_unowned', level=2, manual='Reattribuer ou supprimer les fichiers orphelins.'),
    R(id='LNX-D-SUID', title='Aucun binaire SUID/SGID hors repertoires systeme', sev='high', cat='Fichiers', os=RH, type='func', fn='lx_suid', level=1, conf='medium',
      manual='Verifier la legitimite de chaque binaire ; retirer le bit (chmod u-s,g-s) si non justifie.')]


# --- Cartographie MITRE ATT&CK (orientation, a valider selon votre referentiel) et exploitabilite
MITRE = {
    'WIN-001': ['T1210'], 'WIN-002': ['T1210'], 'WIN-003': ['T1110.002'], 'WIN-004': ['T1557'], 'WIN-005': ['T1003.001'],
    'WIN-006': ['T1003.001'], 'WIN-007': ['T1087'], 'WIN-008': ['T1087'], 'WIN-009': ['T1557'], 'WIN-010': ['T1557'],
    'WIN-011': ['T1548.002'], 'WIN-012': ['T1548.002'], 'WIN-013': ['T1091'], 'WIN-014': ['T1021.001'], 'WIN-015': ['T1021.001'],
    'WIN-017': ['T1059.001'], 'WIN-018': ['T1562.004'], 'WIN-019': ['T1562.004'], 'WIN-020': ['T1562.004'], 'WIN-021': ['T1070'],
    'WIN-022': ['T1557.001'], 'WIN-023': ['T1021.006'], 'WIN-024': ['T1021.006'], 'WIN-025': ['T1548'], 'WIN-026': ['T1003'],
    'WIN-027': ['T1003.005'], 'WIN-040': ['T1112'], 'WIN-041': ['T1068'], 'WIN-050': ['T1110'], 'WIN-051': ['T1110'],
    'WIN-055': ['T1110'], 'WIN-057': ['T1078.001'], 'WIN-058': ['T1552'],
    'WIN-060': ['T1562.002'], 'WIN-061': ['T1562.002'], 'WIN-062': ['T1562.002'], 'WIN-063': ['T1562.002'], 'WIN-064': ['T1562.002'], 'WIN-065': ['T1562.002'],
    'LNX-SSH-PERMITROOTLOGIN': ['T1021.004', 'T1078'], 'LNX-SSH-PERMITEMPTYPASSWORDS': ['T1078'], 'LNX-SSH-MAXAUTHTRIES': ['T1110'],
    'LNX-EMPTYPW': ['T1078'], 'LNX-UID0': ['T1078'], 'LNX-NOPASSWD': ['T1548.003'], 'LNX-SVC-TELNET': ['T1021'], 'LNX-SVC-RSH': ['T1021'],
    'LNX-SVC-FIREWALLD': ['T1562.004'], 'LNX-SVC-AUDITD': ['T1562.012'], 'LNX-SELINUX': ['T1562.001'],
}
# faiblesses massivement exploitees : le risque est pondere x1.5
EXPLOIT = set(['WIN-001', 'WIN-004', 'WIN-005', 'WIN-006', 'WIN-009', 'WIN-010', 'WIN-014', 'WIN-022', 'WIN-025', 'WIN-041', 'WIN-055',
               'LNX-SSH-PERMITEMPTYPASSWORDS', 'LNX-SSH-PERMITROOTLOGIN', 'LNX-EMPTYPW', 'LNX-UID0', 'LNX-SVC-TELNET', 'LNX-SVC-RSH'])
MITRE.update({'WIN-071': ['T1557'], 'WIN-072': ['T1555'], 'WIN-074': ['T1078'], 'WIN-079': ['T1550.002'], 'WIN-083': ['T1552.002'], 'WIN-084': ['T1552.002'],
              'WIN-085': ['T1021.001'], 'WIN-091': ['T1204'], 'WIN-092': ['T1562.001'], 'WIN-093': ['T1562.001'], 'WIN-098': ['T1059'], 'WIN-101': ['T1557'],
              'WIN-102': ['T1557'], 'WIN-104': ['T1068'], 'WIN-117': ['T1040'], 'WIN-118': ['T1040'], 'WIN-120': ['T1003.001'], 'WIN-121': ['T1134'],
              'WIN-130': ['T1562.001'], 'WIN-131': ['T1005'], 'WIN-136': ['T1078'], 'WIN-138': ['T1574.009'], 'WIN-139': ['T1021', 'T1040'], 'WIN-144': ['T1210'],
              'WIN-145': ['T1562.010'], 'WIN-150': ['T1021'], 'WIN-154': ['T1187'], 'LNX-SSH-PASSWORDAUTHENTICATION': ['T1110'], 'LNX-FAILLOCK': ['T1110'],
              'LNX-AUDITRULES': ['T1562.012'], 'LNX-D-SUID': ['T1548.001'], 'LNX-SYSSHELL': ['T1078.003'], 'LNX-REPOGPG': ['T1195'], 'LNX-LISTEN': ['T1046'],
              'LNX-SSH-ALLOWTCPFORWARDING': ['T1572'], 'LNX-SUDO-USEPTY': ['T1548.003']})
EXPLOIT.update(['WIN-079', 'WIN-138', 'WIN-104', 'WIN-144', 'WIN-154', 'LNX-D-SUID'])
for _r in RULES + DEEP_RULES:
    _r['mitre'] = MITRE.get(_r['id'], [])
    _r['exploit'] = _r['id'] in EXPLOIT


# --- Controle des correctifs de securite en attente (option --patch)
def lx_patches():
    tool = 'dnf' if shutil.which('dnf') else 'yum'
    rc, out, err = run([tool, '-q', 'updateinfo', 'list', 'security'], timeout=600)
    if rc == 127:
        raise NA('gestionnaire de paquets indisponible')
    if rc != 0:
        raise NA('updateinfo indisponible (depots/abonnement ?)')
    adv = {}
    for l in out.splitlines():
        p = l.split()
        if len(p) >= 2 and '/Sec.' in p[1]:
            adv[p[0]] = p[1].split('/')[0]
    c = sum(1 for v in adv.values() if v == 'Critical')
    i = sum(1 for v in adv.values() if v == 'Important')
    return (c + i == 0, '%d avis securite en attente (%d critiques, %d importants)' % (len(adv), c, i))


def win_patches():
    ps = ("$s=New-Object -ComObject Microsoft.Update.Session;"
          "$r=$s.CreateUpdateSearcher().Search(\"IsInstalled=0 and Type='Software' and IsHidden=0\");"
          "@($r.Updates | ForEach-Object {[pscustomobject]@{T=$_.Title;S=[string]$_.MsrcSeverity}}) | ConvertTo-Json -Compress")
    rc, out, err = run(['powershell', '-NoProfile', '-NonInteractive', '-Command', ps], timeout=900)
    if rc != 0:
        raise NA('Windows Update indisponible : ' + err.strip()[:80])
    data = json.loads(out) if out.strip() else []
    data = [data] if isinstance(data, dict) else data
    c = sum(1 for u in data if u.get('S') == 'Critical')
    i = sum(1 for u in data if u.get('S') == 'Important')
    return (c + i == 0, '%d mises a jour en attente (%d critiques, %d importantes)' % (len(data), c, i))


PATCH_RULES = [
    R(id='WIN-PATCH', title='Correctifs de securite critiques/importants installes', sev='high', cat='Patch', os=['win'], type='func', fn='win_patches',
      manual='Deployer les mises a jour via WSUS/SCCM/Intune par anneaux (pilote puis production).'),
    R(id='LNX-PATCH', title='Correctifs de securite critiques/importants installes', sev='high', cat='Patch', os=['rhel'], type='func', fn='lx_patches',
      manual='dnf/yum update --security, apres test sur un environnement pilote ; planifier le redemarrage si noyau.')]
for _r in PATCH_RULES:
    _r['mitre'], _r['exploit'] = ['T1190'], True


FUNC_LIKE = ('func', 'fileglob', 'auditrules')
OPS = ('eq', 'ne', 'ge', 'le', 'range', 'in', 'notcontains', 'superset', 'absent', 'seteq', 'contains')

# Pourquoi c'est important (explications synthetiques affichees dans les rapports)
WHY = {
    'WIN-001': 'SMBv1 est le protocole exploite par les vers de type WannaCry/NotPetya ; il n\'a plus aucun usage legitime.',
    'WIN-005': 'WDigest permet de recuperer les mots de passe en clair dans la memoire de LSASS.',
    'WIN-006': 'Proteger LSASS (PPL) empeche la plupart des outils d\'extraction d\'identifiants en memoire.',
    'WIN-009': 'Sans signature SMB obligatoire, l\'authentification peut etre relayee vers ce serveur (NTLM relay).',
    'WIN-010': 'Sans signature SMB cote client, la machine peut etre redirigee vers un serveur pirate.',
    'WIN-014': 'NLA impose l\'authentification avant l\'ouverture de session RDP et reduit la surface d\'attaque.',
    'WIN-022': 'LLMNR/NBT-NS permettent a un attaquant du reseau local de capturer des authentifications NTLM.',
    'WIN-025': 'AlwaysInstallElevated permet a tout utilisateur d\'installer un MSI avec les droits SYSTEM.',
    'WIN-026': 'VBS/Credential Guard isole les secrets d\'authentification du systeme d\'exploitation.',
    'WIN-041': 'Le spooler d\'impression a ete l\'origine de plusieurs vulnerabilites critiques (PrintNightmare).',
    'WIN-055': 'Sans verrouillage de compte, les attaques par force brute peuvent s\'enchainer sans limite.',
    'WIN-079': 'Sans ce reglage, un compte administrateur local peut etre utilise a distance sans filtrage UAC (pass-the-hash).',
    'WIN-104': 'Restreindre l\'installation de pilotes d\'imprimante bloque une voie d\'elevation de privileges connue.',
    'WIN-120': 'Le droit de debogage permet de lire la memoire de n\'importe quel processus, y compris LSASS.',
    'WIN-138': 'Un chemin de service non cite permet a un utilisateur local de placer un binaire execute en SYSTEM.',
    'WIN-139': 'Les ports legacy exposes (Telnet, FTP, rexec...) transmettent des identifiants en clair.',
    'WIN-144': 'La presence du composant SMB1 permet sa reactivation ; il doit etre retire.',
    'WIN-145': 'PowerShell 2.0 contourne la journalisation moderne (AMSI, ScriptBlock) : technique de repli des attaquants.',
    'WIN-154': 'Le client WebDAV permet de forcer des authentifications NTLM vers un serveur controle par l\'attaquant.',
    'WIN-017': 'La journalisation des blocs de script permet de reconstituer l\'activite PowerShell malveillante.',
    'WIN-098': 'La ligne de commande des processus est une source de detection essentielle (EDR/SIEM).',
    'WIN-130': 'Sans antimalware actif et a jour, les menaces connues ne sont pas bloquees.',
    'WIN-131': 'BitLocker protege les donnees en cas de perte ou de vol du poste.',
    'WIN-PATCH': 'Les correctifs de securite critiques corrigent des vulnerabilites activement exploitees.',
    'LNX-PATCH': 'Les correctifs de securite critiques corrigent des vulnerabilites activement exploitees.',
    'LNX-SSH-PERMITROOTLOGIN': 'Un acces SSH direct en root supprime la tracabilite individuelle et cible le compte le plus puissant.',
    'LNX-SSH-PERMITEMPTYPASSWORDS': 'Autoriser les mots de passe vides ouvre l\'acces a tout compte mal configure.',
    'LNX-SSH-PASSWORDAUTHENTICATION': 'L\'authentification par cle elimine les attaques par force brute sur les mots de passe.',
    'LNX-FAILLOCK': 'Le verrouillage apres echecs limite la force brute sur les comptes locaux et SSH.',
    'LNX-SVC-AUDITD': 'Sans auditd actif, les actions sensibles ne sont pas tracees au niveau noyau.',
    'LNX-AUDITRULES': 'Sans regles d\'audit, auditd tourne mais n\'enregistre pas les modifications critiques.',
    'LNX-NOPASSWD': 'NOPASSWD permet l\'elevation de privileges sans authentification : un compte compromis devient root.',
    'LNX-SELINUX': 'SELinux en enforcing confine les processus compromis et limite la propagation.',
    'LNX-EMPTYPW': 'Un compte sans mot de passe est un acces direct au systeme.',
    'LNX-UID0': 'Tout compte UID 0 dispose des droits root complets.',
    'LNX-REPOGPG': 'Sans verification GPG, un paquet modifie ou malveillant peut etre installe.',
    'LNX-D-SUID': 'Un binaire SUID hors repertoires systeme est un vecteur classique d\'elevation de privileges ou de persistance.',
    'LNX-LISTEN': 'Les services legacy exposes (telnet, rsh, tftp...) n\'offrent ni chiffrement ni authentification robuste.',
    'LNX-SVC-TELNET': 'Telnet transmet les identifiants en clair.',
    'LNX-TIMESYNC': 'Des horloges desynchronisees rendent la correlation des journaux et Kerberos/TLS peu fiables.',
}
ISO = {'Authentification': 'A.5.17, A.8.5', 'Comptes': 'A.5.18, A.8.2', 'Reseau': 'A.8.20, A.8.22', 'Acces distant': 'A.8.20, A.6.7', 'Journalisation': 'A.8.15, A.8.16',
       'Systeme': 'A.8.9', 'Services': 'A.8.9, A.8.19', 'Fichiers': 'A.5.15, A.8.3', 'Noyau/Reseau': 'A.8.9, A.8.20', 'SSH': 'A.8.20, A.8.24', 'Patch': 'A.8.8',
       'Antimalware': 'A.8.7', 'Chiffrement': 'A.8.24', 'Exposition': 'A.8.20', 'Vie privee': 'A.5.34'}

CHAINS = [
    dict(id='CH-NTLM', os='win', name='Relais NTLM et vol d\'identifiants sur le reseau local', ids=['WIN-009', 'WIN-010', 'WIN-022', 'WIN-004', 'WIN-154', 'WIN-078'], min=3, first='WIN-022',
         mitre=['T1557.001', 'T1187'], story='Un attaquant present sur le reseau peut forcer la machine a s\'authentifier (LLMNR, WebDAV), capturer ou relayer l\'authentification NTLM, puis acceder a d\'autres systemes faute de signature SMB.'),
    dict(id='CH-CRED', os='win', name='Extraction des identifiants en memoire (LSASS)', ids=['WIN-005', 'WIN-006', 'WIN-026', 'WIN-120', 'WIN-072', 'WIN-027'], min=3, first='WIN-005',
         mitre=['T1003.001'], story='Avec des droits locaux eleves, un attaquant peut extraire mots de passe, empreintes et tickets de la memoire de LSASS, puis se deplacer lateralement.'),
    dict(id='CH-RDP', os='win', needs=['rdp'], name='Bureau a distance expose a la force brute', ids=['WIN-014', 'WIN-085', 'WIN-055', 'WIN-050', 'WIN-061', 'WIN-088'], min=3, first='WIN-014',
         mitre=['T1021.001', 'T1110'], story='Le Bureau a distance est actif mais l\'authentification, le verrouillage de compte ou la detection des echecs sont insuffisants : prise de controle par force brute ou vol d\'identifiants.'),
    dict(id='CH-EVASION', os='win', name='Execution de scripts sans traces ni detection', ids=['WIN-017', 'WIN-145', 'WIN-098', 'WIN-130', 'WIN-099'], min=3, first='WIN-145',
         mitre=['T1059.001', 'T1562.010'], story='Un attaquant peut executer des scripts PowerShell (y compris en retrogradant en v2) sans journalisation exploitable ni blocage par l\'antimalware.'),
    dict(id='CH-SMB1', os='win', name='Propagation par protocoles legacy (SMBv1)', ids=['WIN-001', 'WIN-002', 'WIN-144', 'WIN-070'], min=2, first='WIN-001',
         mitre=['T1210'], story='SMBv1 reste disponible : exposition aux vers de type WannaCry/NotPetya et a la propagation laterale automatique.'),
    dict(id='CH-PRINT', os='win', name='Elevation de privileges via l\'impression (PrintNightmare)', ids=['WIN-041', 'WIN-104', 'WIN-PATCH'], min=2, first='WIN-104',
         mitre=['T1068'], story='Spooler actif, installation de pilotes non restreinte et/ou correctifs manquants : execution de code avec les droits SYSTEM.'),
    dict(id='CH-LPE-WIN', os='win', name='Elevation de privileges locale', ids=['WIN-025', 'WIN-138', 'WIN-011', 'WIN-079', 'WIN-136'], min=2, first='WIN-138',
         mitre=['T1548', 'T1574.009'], story='Plusieurs voies d\'elevation locale sont ouvertes (MSI eleve, chemins de service non cites, UAC, comptes sans mot de passe).'),
    dict(id='CH-SSH', os='rhel', name='Acces root par force brute via SSH', ids=['LNX-SSH-PERMITROOTLOGIN', 'LNX-SSH-PASSWORDAUTHENTICATION', 'LNX-SSH-MAXAUTHTRIES', 'LNX-FAILLOCK', 'LNX-SSH-PERMITEMPTYPASSWORDS'],
         min=3, first='LNX-SSH-PERMITROOTLOGIN', mitre=['T1110', 'T1021.004'], story='Le compte root est atteignable par mot de passe via SSH sans verrouillage efficace : force brute ou bourrage d\'identifiants menant a la compromission complete.'),
    dict(id='CH-BLIND-LNX', os='rhel', name='Absence de tracabilite des actions privilegiees', ids=['LNX-SVC-AUDITD', 'LNX-AUDITRULES', 'LNX-PKGREQ-AUDIT', 'LNX-SVC-RSYSLOG', 'LNX-NOPASSWD'], min=2, first='LNX-AUDITRULES',
         mitre=['T1562.012'], story='Les actions sensibles ne seraient pas journalisees : une compromission ou un abus de privileges serait difficile a detecter et a prouver.'),
    dict(id='CH-LEGACY-LNX', os='rhel', name='Protocoles en clair exposes', ids=['LNX-SVC-TELNET', 'LNX-SVC-RSH', 'LNX-SVC-TFTP', 'LNX-PKG-TELNET', 'LNX-PKG-RSH', 'LNX-LISTEN'], min=2, first='LNX-SVC-TELNET',
         mitre=['T1040', 'T1021'], story='Des services sans chiffrement (telnet, rsh, tftp) sont installes ou exposes : interception d\'identifiants et acces non authentifie.'),
    dict(id='CH-PRIVESC-LNX', os='rhel', name='Elevation de privileges locale facilitee', ids=['LNX-NOPASSWD', 'LNX-SUDO-USEPTY', 'LNX-D-SUID', 'LNX-D-WORLDWRITE', 'LNX-SYSSHELL', 'LNX-EMPTYPW', 'LNX-UID0'], min=2, first='LNX-EMPTYPW',
         mitre=['T1548', 'T1078'], story='Plusieurs elements facilitent le passage a root (sudo sans mot de passe, binaires SUID inattendus, comptes faibles).'),
]


def detect_context(plat):
    c = {'server': 'winserver' in plat['tags'], 'client': 'winclient' in plat['tags'], 'roles': []}
    if plat['family'] == 'win' and IS_WIN:
        try:
            d = ps('Get-CimInstance Win32_ComputerSystem | Select-Object PartOfDomain,Domain,DomainRole | ConvertTo-Json -Compress', 60) or {}
            c['domain'] = bool(d.get('PartOfDomain'))
            c['dc'] = d.get('DomainRole') in (4, 5)
            if c['domain']:
                c['domain_name'] = str(d.get('Domain'))
        except Exception:
            c['domain'] = c['dc'] = False
        try:
            k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'SYSTEM\CurrentControlSet\Control\Terminal Server', 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
            c['rdp'] = winreg.QueryValueEx(k, 'fDenyTSConnections')[0] == 0
        except OSError:
            c['rdp'] = False
        for key, svc, label in (('iis', 'W3SVC', 'IIS'), ('sql', 'MSSQLSERVER', 'SQL Server'), ('hyperv', 'vmms', 'Hyper-V'), ('print', 'Spooler', 'Impression')):
            try:
                winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'SYSTEM\CurrentControlSet\Services\%s' % svc, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
                c[key] = True
                c['roles'].append(label)
            except OSError:
                c[key] = False
        if c.get('dc'):
            c['roles'].insert(0, 'Controleur de domaine')
        if c.get('rdp'):
            c['roles'].append('Bureau a distance')
    elif plat['family'] == 'linux':
        c['container_host'] = any(run(['systemctl', 'is-active', u])[0] == 0 for u in ('docker.service', 'containerd.service', 'kubelet.service', 'crio.service')) or os.path.exists('/var/run/docker.sock')
        c['virt'] = (run(['systemd-detect-virt'])[1].strip() or 'none')
        try:
            c['fips'] = open('/proc/sys/crypto/fips_enabled').read().strip() == '1'
        except (IOError, OSError):
            c['fips'] = False
        c['selinux'] = (run(['getenforce'])[1].strip().lower() or 'n/a')
        ports = {}
        try:
            ports = dict((p, n) for a, p, n in _ss_listen() if a not in LOOPBACK)
        except Exception:
            pass
        for port, label in ((22, 'SSH'), (80, 'Web'), (443, 'Web'), (3306, 'MySQL/MariaDB'), (5432, 'PostgreSQL'), (2049, 'NFS'), (445, 'Samba'), (53, 'DNS'), (25, 'SMTP'), (389, 'LDAP'), (636, 'LDAP'), (6443, 'Kubernetes API')):
            if port in ports and label not in c['roles']:
                c['roles'].append(label)
        if c['container_host']:
            c['roles'].append('Hote de conteneurs')
    return c


def describe(r):
    t, op, e = r['type'], r.get('op', 'eq'), r.get('exp')
    if t == 'file':
        return 'mode <= %s, proprietaire %s' % (oct(r['max']).replace('0o', '0'), r.get('owner', 'root'))
    if t in FUNC_LIKE:
        return 'conforme'
    if op == 'absent':
        return 'valeur absente'
    if op == 'superset':
        return 'journaliser : ' + ' + '.join({'s': 'Succes', 'f': 'Echec'}[c] for c in e)
    if op == 'seteq':
        return 'exactement : ' + (', '.join(e) if e else 'personne')
    if op == 'contains':
        return 'inclut : ' + ', '.join(e)
    if op == 'range':
        return 'entre %s et %s' % tuple(e)
    if op == 'in':
        return 'parmi ' + ', '.join(map(str, e))
    if op == 'notcontains':
        return 'sans ' + ', '.join(e)
    return {'eq': '= %s', 'ne': '!= %s', 'ge': '>= %s', 'le': '<= %s'}[op] % e


def compliant(r, a):
    t, op, e = r['type'], r.get('op', 'eq'), r.get('exp')
    if t == 'file':
        return (a['mode'] & ~r['max']) == 0 and a['owner'] == r.get('owner', 'root')
    if t in FUNC_LIKE:
        return a[0]
    if op == 'seteq':
        return sorted(x.upper() for x in e) == sorted(a)
    if op == 'contains':
        return all(x.upper() in a for x in e)
    if op == 'superset':
        return all(c in a for c in e)
    if op == 'notcontains':
        return not any(x in str(a).lower() for x in e)
    if op == 'in':
        return any(eqv(a, x) for x in e)
    if op == 'eq':
        return eqv(a, e)
    if op == 'ne':
        return not eqv(a, e)
    n = num(a)
    if n is None:
        return False
    return {'ge': lambda: n >= e, 'le': lambda: n <= e, 'range': lambda: e[0] <= n <= e[1]}[op]()


def show(r, a):
    if r['type'] == 'file':
        return '%s %s' % (oct(a['mode']).replace('0o', '0'), a['owner'])
    if r['type'] in FUNC_LIKE:
        return a[1]
    if isinstance(a, list):
        return ', '.join(map(str, a)) or 'personne'
    if r.get('op') == 'superset':
        return {'': 'aucun', 's': 'Succes', 'f': 'Echec', 'sf': 'Succes + Echec'}[a]
    return str(a)


def fix_value(r):
    if r['type'] == 'func':
        return None
    if r['type'] == 'file':
        return r.get('fix', r['max'])
    return r.get('fix')


def applicable(r, ctx):
    for k in r.get('needs', []):
        if not ctx.get(k):
            return 'sans objet : composant absent (%s)' % k
    for k in r.get('skip_if', []):
        if ctx.get(k):
            return 'sans objet : contexte "%s"' % k.replace('_', ' ')
    return None


def audit_rule(r, ctx=None):
    rec = {'id': r['id'], 'title': r['title'], 'sev': r['sev'], 'cat': r.get('cat', ''), 'impact': r['impact'], 'expected': describe(r),
           'actual': '', 'status': '', 'note': r['note'], 'manual': r['manual'], 'action': '', 'has_fix': fix_value(r) is not None,
           'mitre': r.get('mitre', []), 'risk': round(SEV_W[r['sev']] * (1.5 if r.get('exploit') else 1.0), 1),
           'level': r.get('level', 1), 'conf': r.get('conf', 'high'), 'why': WHY.get(r['id'], ''), 'iso': ISO.get(r.get('cat', ''), '')}
    why = applicable(r, ctx or {})
    if why:
        rec.update(status='NA', actual=why)
        return rec
    try:
        a = HANDLERS[r['type']].read(r)
    except NA as e:
        rec.update(status='NA', actual=str(e))
        return rec
    except Exception as e:
        rec.update(status='ERROR', actual=str(e))
        return rec
    if r.get('op') == 'absent' and r['type'] not in FUNC_LIKE:
        ok = a is None
        rec.update(status='PASS' if ok else 'FAIL', actual='absent' if ok else ('present (valeur masquee)' if r.get('secret') else str(a)))
        return rec
    if r['type'] in FUNC_LIKE:
        rec.update(status='INFO' if a[0] is None else ('PASS' if a[0] else 'FAIL'), actual=a[1])
        return rec
    if a is None:
        if r.get('absent_ok'):
            rec.update(status='PASS', actual='absent (valeur par defaut sure)')
        else:
            rec.update(status='FAIL', actual='non configure')
    else:
        rec.update(status='PASS' if compliant(r, a) else 'FAIL', actual=show(r, a))
    return rec


def eval_chains(results, tags, ctx):
    """Correle les ecarts en scenarios d'attaque exposes."""
    st = dict((x['id'], x) for x in results)
    out = []
    for c in CHAINS:
        if c['os'] not in tags or any(not ctx.get(k) for k in c.get('needs', [])):
            continue
        present = [i for i in c['ids'] if i in st and st[i]['status'] not in ('NA', 'ERROR')]
        fails = [i for i in present if st[i]['status'] == 'FAIL']
        if len(fails) < c.get('min', len(c['ids'])):
            continue
        risk = round(sum(st[i]['risk'] for i in fails) * 1.2, 1)
        best = sorted(fails, key=lambda i: (not (st[i]['has_fix'] and st[i]['impact'] == 'safe'), -st[i]['risk']))[0]
        first = c['first'] if c['first'] in fails else best
        out.append({'id': c['id'], 'name': c['name'], 'story': c['story'], 'mitre': c['mitre'], 'fails': fails, 'present': len(present), 'risk': risk, 'first': first,
                    'sev': 'critical' if (risk >= 35 or len(fails) == len(present)) else 'high'})
    return sorted(out, key=lambda x: -x['risk'])


def selftest():
    allr = RULES + PATCH_RULES + DEEP_RULES
    ids = [r['id'] for r in allr]
    errs = ['ID en double : ' + i for i in sorted(set(i for i in ids if ids.count(i) > 1))]
    tags = set(['win', 'winclient', 'winserver', 'win10', 'win11', 'win2016', 'rhel', 'rhel7', 'rhel8', 'rhel9'])
    for r in allr:
        i = r['id']
        if r['type'] not in HANDLERS:
            errs.append('%s : type inconnu %s' % (i, r['type']))
        if r['sev'] not in SEV_W:
            errs.append('%s : severite invalide' % i)
        if r['impact'] not in ('safe', 'impactful'):
            errs.append('%s : impact invalide' % i)
        if r['type'] not in FUNC_LIKE and r.get('op', 'eq') not in OPS:
            errs.append('%s : operateur invalide' % i)
        if not set(r['os']) <= tags:
            errs.append('%s : etiquette OS inconnue %s' % (i, r['os']))
        if r['type'] in ('reg', 'wsvc') and not (r.get('key') and r.get('name')):
            errs.append('%s : cle/nom registre manquants' % i)
        if r['type'] == 'func' and r['fn'] not in globals():
            errs.append('%s : fonction %s absente' % (i, r['fn']))
        if r.get('op') == 'range' and len(r['exp']) != 2:
            errs.append('%s : plage invalide' % i)
        if r.get('secret') and r.get('fix') is not None:
            errs.append('%s : une regle "secret" ne doit pas avoir de correction automatique' % i)
    for c in CHAINS:
        errs += ['%s : regle inconnue %s' % (c['id'], i) for i in c['ids'] if i not in ids]
        if c['first'] not in c['ids']:
            errs.append('%s : "first" hors liste' % c['id'])
    errs += ['WHY orphelin : ' + i for i in WHY if i not in ids]
    errs += ['MITRE orphelin : ' + i for i in MITRE if i not in ids]
    return errs, len(allr)


def remediate(r, rec, apply, impactful, snap):
    fv = fix_value(r)
    if fv is None:
        rec['action'] = 'manuel'
        return
    if r['impact'] == 'impactful' and not impactful:
        rec['action'] = 'reporte (impact potentiel : --include-impactful)'
        return
    if not apply:
        rec['action'] = 'simulation : serait corrige'
        return
    h = HANDLERS[r['type']]
    try:
        before = h.snapshot(r)
        h.write(r, fv)
        a = h.read(r)
        if a is not None and compliant(r, a):
            snap.append({'id': r['id'], 'rule': r, 'before': before})
            rec.update(status='REMEDIATED', actual=show(r, a), action='applique')
        else:
            snap.append({'id': r['id'], 'rule': r, 'before': before})
            rec['action'] = 'applique mais non effectif (redemarrage/GPO ?)'
    except Exception as e:
        rec['action'] = 'echec : %s' % e


def load_exceptions(path):
    if not path or not os.path.exists(path):
        return {}
    return json.load(open(path))


def apply_exceptions(rec, exc):
    e = exc.get(rec['id'])
    if not e or rec['status'] != 'FAIL':
        return
    exp = e.get('expires')
    if exp and exp < datetime.date.today().isoformat():
        rec['note'] = (rec['note'] + ' ' if rec['note'] else '') + 'Exception expiree le %s.' % exp
        return
    rec['status'] = 'EXCEPTION'
    rec['note'] = 'Exception : %s (resp. %s, jusqu\'au %s)' % (e.get('reason', '?'), e.get('owner', '?'), exp or 'illimite')


def score(results):
    tot = sum(SEV_W[x['sev']] for x in results if x['status'] in ('PASS', 'FAIL', 'REMEDIATED'))
    ok = sum(SEV_W[x['sev']] for x in results if x['status'] in ('PASS', 'REMEDIATED'))
    return round(100.0 * ok / tot, 1) if tot else 100.0


def waves(results):
    f = [x for x in results if x['status'] == 'FAIL']
    key = lambda x: (-x['risk'], x['id'])
    w1 = sorted([x for x in f if x['has_fix'] and x['impact'] == 'safe'], key=key)
    w2 = sorted([x for x in f if x['has_fix'] and x['impact'] == 'impactful'], key=key)
    w3 = sorted([x for x in f if not x['has_fix']], key=key)
    return [('Vague 1 - correction automatique sure (a deployer en premier)', w1),
            ('Vague 2 - a tester avant deploiement (impact potentiel)', w2),
            ('Vague 3 - remediation manuelle', w3)]


def drift(out, host, current, stamp):
    prev = sorted([f for f in os.listdir(out) if f.startswith(host + '_') and f.endswith('.json') and 'snapshot' not in f and stamp not in f])
    if not prev:
        return None
    try:
        old = {x['id']: x['status'] for x in json.load(open(os.path.join(out, prev[-1])))['results']}
    except Exception:
        return None
    cur = {x['id']: x for x in current}
    return {'since': prev[-1],
            'regressions': [i for i, x in cur.items() if x['status'] == 'FAIL' and old.get(i) in ('PASS', 'REMEDIATED')],
            'fixed': [i for i, x in cur.items() if x['status'] in ('PASS', 'REMEDIATED') and old.get(i) == 'FAIL'],
            'new_failures': [i for i, x in cur.items() if x['status'] == 'FAIL' and i not in old]}


# -------------------------------------------------------------------- rapport
CSS = """body{font-family:Segoe UI,Arial,sans-serif;margin:0;background:#f4f6f8;color:#1c2733}header{background:#12263f;color:#fff;padding:20px 28px}
h1{margin:0 0 4px;font-size:22px}main{padding:20px 28px}.cards{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:18px}
.card{background:#fff;border-radius:8px;padding:14px 18px;box-shadow:0 1px 3px rgba(0,0,0,.12);min-width:120px}.card b{font-size:26px;display:block}
.score{font-size:42px!important}table{width:100%;border-collapse:collapse;background:#fff;font-size:13px}th,td{padding:7px 9px;border-bottom:1px solid #e3e8ee;text-align:left;vertical-align:top}
th{background:#e9eef4}.s-critical{color:#b00020;font-weight:700}.s-high{color:#d4560b;font-weight:700}.s-medium{color:#b58900}.s-low{color:#4a6}
.PASS,.REMEDIATED{color:#1a7f37;font-weight:700}.FAIL{color:#b00020;font-weight:700}.EXCEPTION{color:#6a4fb3}.NA,.ERROR{color:#777}
button{border:1px solid #9ab;background:#fff;border-radius:14px;padding:4px 12px;margin:0 4px 8px 0;cursor:pointer}button.on{background:#12263f;color:#fff}
input{padding:5px 8px;margin-bottom:8px}.box{background:#fff;border-radius:8px;padding:12px 18px;margin-bottom:14px;box-shadow:0 1px 3px rgba(0,0,0,.12)}small{color:#667}"""
JS = """function f(s){document.querySelectorAll('button[data-s]').forEach(b=>b.classList.toggle('on',b.dataset.s==s));
document.querySelectorAll('tbody tr').forEach(r=>{r.dataset.hs=(s=='ALL'||r.dataset.st==s)?1:0;u(r)})}
function q(){document.querySelectorAll('tbody tr').forEach(u)}
function u(r){var t=document.getElementById('q').value.toLowerCase();r.style.display=(r.dataset.hs!='0'&&r.textContent.toLowerCase().indexOf(t)>-1)?'':'none'}"""


def cat_scores(results):
    d = {}
    for x in results:
        if x['status'] in ('PASS', 'FAIL', 'REMEDIATED'):
            t = d.setdefault(x['cat'], [0, 0])
            t[0] += SEV_W[x['sev']]
            if x['status'] != 'FAIL':
                t[1] += SEV_W[x['sev']]
    return dict((c, round(100.0 * v[1] / v[0])) for c, v in d.items() if v[0])


def col(s):
    return '#1a7f37' if s >= 80 else ('#d4890b' if s >= 60 else '#b00020')


CSS2 = CSS + """.bar{display:flex;align-items:center;gap:8px;margin:3px 0;font-size:13px}.bar span{width:150px}.bar div{flex:1;background:#e3e8ee;border-radius:5px}
.bar i{display:block;height:10px;border-radius:5px}.hm td{text-align:center;color:#fff;font-weight:600}.hm td:first-child{color:#1c2733;text-align:left}"""


def write_reports(out, base, meta, results, wv, dr, chains):
    json.dump({'meta': meta, 'results': results, 'drift': dr, 'chains': chains}, open(os.path.join(out, base + '.json'), 'w'), indent=1)
    with open(os.path.join(out, base + '.csv'), 'w', newline='', encoding='utf-8-sig') as f:
        w = csv.writer(f, delimiter=';')
        w.writerow(['ID', 'Severite', 'Risque', 'Niveau', 'Categorie', 'ISO 27001 (indicatif)', 'Controle', 'Statut', 'Constate', 'Attendu', 'MITRE', 'Confiance', 'Impact', 'Action', 'Pourquoi', 'Note'])
        for x in results:
            w.writerow([x['id'], x['sev'], x['risk'], x['level'], x['cat'], x['iso'], x['title'], x['status'], x['actual'], x['expected'], ' '.join(x['mitre']), x['conf'], x['impact'],
                        x['action'], x['why'], x['note'] or x['manual']])
    e = html.escape
    cnt = {}
    for x in results:
        cnt[x['status']] = cnt.get(x['status'], 0) + 1
    order = sorted(results, key=lambda x: (x['status'] != 'FAIL', -x['risk'], x['id']))
    rows = ''.join(
        '<tr data-st="%s"><td>%s</td><td class="s-%s">%s</td><td>%s</td><td>%s%s<br><small>%s</small><br><small><i>%s</i></small></td><td class="%s">%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>' % (
            x['status'], e(x['id']), x['sev'], x['sev'], e(x['cat']), e(x['title']), ' <small>(confiance moyenne)</small>' if x['conf'] != 'high' else '', e(x['note'] or x['manual']), e(x['why']),
            x['status'], x['status'], e(str(x['actual'])), e(x['expected']), e(' '.join(x['mitre'])), e(x['action'] or ('auto' if x['has_fix'] else '')))
        for x in order)
    bars = ''.join('<div class="bar"><span>%s <small>%s</small></span><div><i style="width:%d%%;background:%s"></i></div><b>%d %%</b></div>' % (e(c), e(ISO.get(c, '')), s, col(s), s)
                   for c, s in sorted(cat_scores(results).items()))
    top = [x for x in order if x['status'] == 'FAIL'][:10]
    toph = '<div class="box"><b>Top 10 des risques a traiter</b><table><tr><th>Risque</th><th>ID</th><th>Controle</th><th>MITRE</th><th>Action</th></tr>%s</table></div>' % ''.join(
        '<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>' % (x['risk'], e(x['id']), e(x['title']), e(' '.join(x['mitre'])),
                                                                              e(x['action'] or ('correction auto' if x['has_fix'] else 'manuelle'))) for x in top) if top else ''
    ch = ''
    if chains:
        ch = '<div class="box" style="border-left:4px solid #b00020"><b>Scenarios d\'attaque exposes (%d)</b>%s</div>' % (len(chains), ''.join(
            '<p><b class="s-%s">[%s]</b> <b>%s</b> <small>(risque %s - %s)</small><br>%s<br><small>Regles en ecart : %s. <b>A corriger en premier : %s</b></small></p>' % (
                c['sev'], c['sev'], e(c['name']), c['risk'], e(' '.join(c['mitre'])), e(c['story']), e(', '.join(c['fails'])), e(c['first'])) for c in chains))
    ctx = meta.get('context', {})
    flags = [k for k in ('domain', 'dc', 'rdp', 'container_host', 'fips') if ctx.get(k)]
    cx = '<div class="box"><b>Contexte detecte</b> <small>(adapte les controles applicables)</small><br>Roles : %s | Particularites : %s | Duree de l\'analyse : %s s | Niveau : %s | Controles : %d</div>' % (
        e(', '.join(ctx.get('roles', [])) or 'non determines'), e(', '.join(flags) or 'aucune'), meta.get('duration_s', '?'), meta.get('level', 2), len(results))
    wh = ''.join('<div class="box"><b>%s</b> (%d)<br>%s</div>' % (e(t), len(l), '<br>'.join('%s <small>[%s - risque %s] %s</small>' % (e(x['title']), x['sev'], x['risk'], e(x['id'])) for x in l) or '<small>Aucun</small>')
                 for t, l in wv)
    dh = ''
    if dr:
        dh = '<div class="box"><b>Derive depuis %s</b><br>Regressions : %s<br>Corriges : %d<br>Nouveaux ecarts : %s</div>' % (
            e(dr['since']), e(', '.join(dr['regressions']) or 'aucune'), len(dr['fixed']), e(', '.join(dr['new_failures']) or 'aucun'))
    btn = ''.join('<button data-s="%s" onclick="f(\'%s\')">%s (%s)</button>' % (s, s, s, c) for s, c in [('ALL', len(results))] + sorted(cnt.items()))
    page = ('<!doctype html><html lang="fr"><head><meta charset="utf-8"><title>HardenGuard - %s</title><style>%s</style></head><body>'
            '<header><h1>Rapport de durcissement - %s</h1><span>%s - %s - mode : %s - HardenGuard %s</span></header><main>'
            '<div class="cards"><div class="card">Score<b class="score" style="color:%s">%s %%</b></div><div class="card">Conformes<b>%d</b></div>'
            '<div class="card">Ecarts<b>%d</b></div><div class="card">Critiques/Eleves<b>%d</b></div><div class="card">Corriges<b>%d</b></div><div class="card">Scenarios d\'attaque<b>%d</b></div></div>'
            '%s%s<div class="box"><b>Score par categorie</b> <small>(correspondance ISO 27001:2022 indicative)</small>%s</div>%s%s%s<h3>Detail des controles</h3>%s <input id="q" placeholder="Filtrer..." oninput="q()">'
            '<table><thead><tr><th>ID</th><th>Sev.</th><th>Categorie</th><th>Controle</th><th>Statut</th><th>Constate</th><th>Attendu</th><th>MITRE</th><th>Action</th></tr></thead><tbody>%s</tbody></table>'
            '</main><script>%s</script></body></html>') % (
        e(meta['host']), CSS2, e(meta['host']), e(meta['os']), e(meta['date']), meta['mode'], VERSION, col(meta['score']), meta['score'],
        cnt.get('PASS', 0) + cnt.get('REMEDIATED', 0), cnt.get('FAIL', 0),
        sum(1 for x in results if x['status'] == 'FAIL' and x['sev'] in ('critical', 'high')), cnt.get('REMEDIATED', 0), len(chains),
        cx, ch, bars, toph, dh, wh, btn, rows, JS)
    with open(os.path.join(out, base + '.html'), 'w', encoding='utf-8') as f:
        f.write(page)


def consolidate(src, out):
    """Fusionne les derniers rapports JSON de chaque machine en un tableau de bord parc."""
    latest = {}
    for fn in sorted(os.listdir(src)):
        if fn.endswith('.json') and 'snapshot' not in fn:
            try:
                j = json.load(open(os.path.join(src, fn)))
                latest[j['meta']['host']] = j
            except Exception:
                continue
    if not latest:
        print('Aucun rapport JSON trouve dans', src)
        return 1
    e = html.escape
    cats = sorted(set(x['cat'] for j in latest.values() for x in j['results']))
    hosts = sorted(latest)
    fleet = {}
    for h in hosts:
        for x in latest[h]['results']:
            if x['status'] == 'FAIL':
                t = fleet.setdefault(x['id'], {'title': x['title'], 'sev': x['sev'], 'risk': x.get('risk', SEV_W[x['sev']]), 'hosts': []})
                t['hosts'].append(h)
    avg = round(sum(latest[h]['meta']['score'] for h in hosts) / float(len(hosts)), 1)
    hm = ''
    for h in hosts:
        cs = cat_scores(latest[h]['results'])
        hm += '<tr><td>%s<br><small>%s</small></td><td style="background:%s">%s</td>%s</tr>' % (
            e(h), e(latest[h]['meta']['os']), col(latest[h]['meta']['score']), latest[h]['meta']['score'],
            ''.join('<td style="background:%s">%s</td>' % (col(cs[c]), cs[c]) if c in cs else '<td style="background:#999">-</td>' for c in cats))
    ranked = sorted(fleet.items(), key=lambda kv: -(kv[1]['risk'] * len(kv[1]['hosts'])))[:20]
    tr = ''.join('<tr><td>%s</td><td>%s</td><td class="s-%s">%s</td><td>%d</td><td>%s</td></tr>' % (
        e(i), e(v['title']), v['sev'], v['sev'], len(v['hosts']), e(', '.join(v['hosts'][:8]) + (' ...' if len(v['hosts']) > 8 else ''))) for i, v in ranked)
    page = ('<!doctype html><html lang="fr"><head><meta charset="utf-8"><title>HardenGuard - parc</title><style>%s</style></head><body>'
            '<header><h1>Tableau de bord du parc</h1><span>%d machines - HardenGuard %s</span></header><main>'
            '<div class="cards"><div class="card">Score moyen<b class="score" style="color:%s">%s %%</b></div><div class="card">Machines<b>%d</b></div>'
            '<div class="card">Ecarts distincts<b>%d</b></div></div><div class="box"><b>Carte de chaleur : score par machine et categorie</b>'
            '<table class="hm"><tr><th>Machine</th><th>Score</th>%s</tr>%s</table></div>'
            '<div class="box"><b>Top 20 des ecarts (risque x nombre de machines)</b><table><tr><th>ID</th><th>Controle</th><th>Sev.</th><th>Machines</th><th>Liste</th></tr>%s</table></div>'
            '</main></body></html>') % (CSS2, len(hosts), VERSION, col(avg), avg, len(hosts), len(fleet), ''.join('<th>%s</th>' % e(c) for c in cats), hm, tr)
    p = os.path.join(out, 'parc_%s.html' % datetime.datetime.now().strftime('%Y%m%d_%H%M%S'))
    with open(p, 'w', encoding='utf-8') as f:
        f.write(page)
    print('Tableau de bord parc :', p)
    return 0


AUD_NAMES = {'{0CCE923F-69AE-11D9-BED3-505054503030}': 'Credential Validation', '{0CCE9215-69AE-11D9-BED3-505054503030}': 'Logon'}


def export_gpo(rules, out, impactful):
    """Genere les artefacts GPO : script PowerShell (registre), modele de securite .inf, script d'audit."""
    d = os.path.join(out, 'gpo_' + datetime.datetime.now().strftime('%Y%m%d_%H%M%S'))
    os.makedirs(d)
    ps = ['# HardenGuard - creation de la GPO de durcissement (a lancer avec RSAT/GPMC sur un poste d\'administration)',
          'Import-Module GroupPolicy', '$Name = "HardenGuard-Baseline"',
          'if (-not (Get-GPO -Name $Name -ErrorAction SilentlyContinue)) { New-GPO -Name $Name | Out-Null }']
    sysacc, svcs, cmd, skipped, priv = [], [], ['@echo off'], [], []
    for r in rules:
        fv = fix_value(r)
        if fv is None:
            continue
        if r['impact'] == 'impactful' and not impactful:
            skipped.append(r['id'])
            continue
        t = r['type']
        if t == 'reg':
            typ = 'String' if r.get('rtype') == 'sz' else 'DWord'
            val = '"%s"' % fv if typ == 'String' else int(fv)
            ps.append('Set-GPRegistryValue -Name $Name -Key "%s" -ValueName "%s" -Type %s -Value %s   # %s (%s)' % (
                r['key'], r['name'], typ, val, r['id'], ','.join(r['os'])))
        elif t == 'secpol':
            sysacc.append('%s = %s' % (r['key'], fv))
        elif t == 'wsvc':
            svcs.append('"%s",%d,""' % (r['svc'], fv))
        elif t == 'secpriv':
            priv.append('%s = %s' % (r['key'], PrivH._fmt(sorted(x.upper() for x in fv))))
        elif t == 'fw':
            pk = {'Domain': 'DomainProfile', 'Private': 'StandardProfile', 'Public': 'PublicProfile'}[r['profile']]
            nm = 'DefaultInboundAction' if r.get('prop') == 'In' else 'EnableFirewall'
            ps.append('Set-GPRegistryValue -Name $Name -Key "HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\%s" -ValueName "%s" -Type DWord -Value 1   # %s' % (pk, nm, r['id']))
        elif t == 'auditpol':
            cmd.append('auditpol /set /subcategory:"%s" /success:%s /failure:%s' % (
                r['guid'], 'enable' if 's' in fv else 'disable', 'enable' if 'f' in fv else 'disable'))
    inf = u'[Unicode]\r\nUnicode=yes\r\n[Version]\r\nsignature="$CHICAGO$"\r\nRevision=1\r\n[System Access]\r\n%s\r\n[Service General Setting]\r\n%s\r\n[Privilege Rights]\r\n%s\r\n' % (
        '\r\n'.join(sysacc), '\r\n'.join(svcs), '\r\n'.join(priv))
    ps.append('Write-Host "GPO $Name : valeurs de registre ecrites. Importer ensuite HardenGuard-Security.inf (voir LISEZMOI.txt)."')
    with open(os.path.join(d, 'Apply-HardenGuardGPO.ps1'), 'w', encoding='utf-8-sig', newline='') as f:
        f.write('\r\n'.join(ps) + '\r\n')
    with open(os.path.join(d, 'HardenGuard-Security.inf'), 'w', encoding='utf-16', newline='') as f:
        f.write(inf)
    with open(os.path.join(d, 'apply_audit.cmd'), 'w', newline='') as f:
        f.write('\r\n'.join(cmd) + '\r\n')
    with open(os.path.join(d, 'LISEZMOI.txt'), 'w', encoding='utf-8') as f:
        f.write(u"""HardenGuard - artefacts GPO (NON TESTES sur un domaine reel : valider en pilote)

1. Apply-HardenGuardGPO.ps1 : cree la GPO 'HardenGuard-Baseline' et y ecrit les valeurs de registre.
2. HardenGuard-Security.inf : dans GPMC, editer la GPO > Configuration ordinateur > Parametres Windows >
   Parametres de securite > clic droit > Importer une strategie... (mots de passe, verrouillage, services).
3. apply_audit.cmd : strategie d'audit avancee (GUID, independant de la langue). A deployer en script de
   demarrage de la GPO, ou a reproduire dans 'Configuration avancee de la strategie d'audit'.
4. Lier la GPO a une OU pilote ; utiliser des filtres WMI par version (Windows 10/11/Server 2016) car
   certaines regles ne concernent que les clients ou que les serveurs (voir commentaires du .ps1).
5. Re-auditer avec : hardenguard.py audit  -> comparer le score avant/apres.

Regles a impact potentiel exclues : %s
""" % (', '.join(skipped) or 'aucune (--include-impactful utilise)'))
    print('Artefacts GPO generes dans', d, '(%d regles a impact potentiel exclues)' % len(skipped))
    return 0


def schedule_cmd(out):
    me = os.path.abspath(__file__)
    print('Surveillance continue : planifier un audit hebdomadaire (la derive est calculee automatiquement).\n')
    if IS_WIN:
        print('schtasks /create /tn "HardenGuard-Audit" /tr "python \\"%s\\" audit --out \\"%s\\"" /sc weekly /d MON /st 02:00 /ru SYSTEM /rl HIGHEST' % (me, os.path.abspath(out)))
    else:
        print('# /etc/cron.d/hardenguard\n0 2 * * 1 root /usr/bin/python3 %s audit --out %s' % (me, os.path.abspath(out)))
    return 0


# ------------------------------------------------------------------- agent central
def _http_json(url, payload=None, token=None, ctx=None, timeout=60):
    import urllib.request
    data = json.dumps(payload).encode('utf-8') if payload is not None else None
    req = urllib.request.Request(url, data=data, method='POST' if data is not None else 'GET')
    req.add_header('Content-Type', 'application/json')
    if token:
        req.add_header('Authorization', 'Bearer ' + token)
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
        return json.loads(r.read().decode('utf-8'))


def _local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(('192.0.2.1', 9))  # aucune donnee envoyee : sert a determiner l'interface sortante
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return ''


def _run_local(args, out, timeout=3600):
    """Execute HardenGuard en sous-processus et renvoie le dernier rapport JSON produit."""
    before = set(os.listdir(out))
    subprocess.run([sys.executable, os.path.abspath(__file__)] + args + ['--out', out], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    new = sorted([f for f in os.listdir(out) if f.endswith('.json') and 'snapshot' not in f and f != 'agent.json' and f not in before],
                 key=lambda f: os.path.getmtime(os.path.join(out, f)))
    if not new:
        raise RuntimeError('aucun rapport produit')
    return json.load(open(os.path.join(out, new[-1])))


def agent_service_help(a):
    me, srv = os.path.abspath(__file__), a.server or 'https://SERVEUR:8443'
    if IS_WIN:
        print('schtasks /create /tn "HardenGuardAgent" /sc onstart /ru SYSTEM /rl HIGHEST /tr "python \\"%s\\" agent --server %s --out C:\\ProgramData\\HardenGuard"' % (me, srv))
    else:
        print('# /etc/systemd/system/hardenguard-agent.service\n[Unit]\nDescription=HardenGuard agent\nAfter=network-online.target\n\n[Service]\n'
              'ExecStart=/usr/bin/python3 %s agent --server %s --out /var/lib/hardenguard\nRestart=always\nRestartSec=30\n\n[Install]\nWantedBy=multi-user.target\n' % (me, srv))
    return 0


def agent_loop(a):
    import urllib.error, ssl, time
    if a.print_service:
        return agent_service_help(a)
    if not a.server:
        print('--server requis')
        return 1
    base = a.server.rstrip('/')
    ctx = None
    if base.startswith('https'):
        ctx = ssl.create_default_context(cafile=a.ca_file) if a.ca_file else ssl.create_default_context()
        if a.insecure:
            print('[!] Verification TLS desactivee (--insecure) : a ne pas utiliser en production.', file=sys.stderr)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
    elif not a.insecure:
        print('Refus : serveur en HTTP clair. Utilisez https:// (ou --insecure pour un test).', file=sys.stderr)
        return 1
    sp = os.path.join(a.out, 'agent.json')
    st = json.load(open(sp)) if os.path.exists(sp) else {}
    host, plat = socket.gethostname(), detect_platform(a.assume_os)
    ident = lambda: {'host': host, 'os': plat['name'], 'ip': _local_ip(), 'interval': a.interval, 'version': VERSION}

    def register():
        key = a.enroll_key or os.environ.get('HG_ENROLL_KEY')
        if not key:
            raise RuntimeError('cle d\'enrolement requise (--enroll-key ou HG_ENROLL_KEY)')
        r = _http_json(base + '/api/agent/register', dict(ident(), enroll_key=key), ctx=ctx)
        st.update(token=r['token'], agent_id=r['agent_id'])
        json.dump(st, open(sp, 'w'))
        try:
            os.chmod(sp, 0o600)
        except OSError:
            pass
        print('[agent] enrole : %s' % r['agent_id'])

    def execute(t):
        action, argv = t.get('action'), []
        if action == 'audit':
            argv = ['audit']
        elif action == 'fix':
            argv = ['fix'] + (['--apply'] if t.get('apply') is True else []) + (['--include-impactful'] if t.get('impactful') is True else [])
        else:
            return  # jamais de commande libre : seules les actions connues sont executees
        if t.get('patch') is True or a.patch:
            argv.append('--patch')
        if a.exceptions:
            argv += ['--exceptions', a.exceptions]
        if a.assume_os:
            argv += ['--assume-os', a.assume_os]
        rep = _run_local(argv, a.out)
        _http_json(base + '/api/agent/report', {'task_id': t.get('id'), 'meta': rep['meta'], 'results': rep['results'], 'chains': rep.get('chains', []), 'context': rep['meta'].get('context', {})}, st['token'], ctx, 120)
        print('[agent] %s termine, score %s %%' % (' '.join(argv), rep['meta']['score']))

    while True:
        try:
            if not st.get('token'):
                register()
            try:
                ci = _http_json(base + '/api/agent/checkin', ident(), st['token'], ctx)
            except urllib.error.HTTPError as e:
                if e.code == 401:  # jeton revoque / agent retire : se re-enroler
                    st.pop('token', None)
                    continue
                raise
            tasks = ci.get('tasks', [])
            if time.time() - st.get('last_audit', 0) > a.audit_every * 3600:
                tasks.insert(0, {'id': None, 'action': 'audit'})
                st['last_audit'] = time.time()
                json.dump(st, open(sp, 'w'))
            for t in tasks:
                try:
                    execute(t)
                except Exception as e:
                    print('[agent] tache en echec : %s' % e, file=sys.stderr)
        except Exception as e:
            print('[agent] %s' % e, file=sys.stderr)
        if a.once:
            return 0
        time.sleep(a.interval)


# ------------------------------------------------------------------------ main
def main():
    ap = argparse.ArgumentParser(description='HardenGuard - audit et durcissement automatique')
    ap.add_argument('command', choices=['audit', 'fix', 'rollback', 'list-rules', 'export-gpo', 'consolidate', 'schedule', 'agent', 'selftest'])
    ap.add_argument('snapshot', nargs='?', help='fichier snapshot (rollback)')
    ap.add_argument('--out', default='hardenguard_out')
    ap.add_argument('--apply', action='store_true', help='fix : applique reellement (sinon simulation)')
    ap.add_argument('--include-impactful', action='store_true')
    ap.add_argument('--exceptions')
    ap.add_argument('--rules', help='regles supplementaires (JSON)')
    ap.add_argument('--only', help='liste d\'IDs separes par des virgules')
    ap.add_argument('--min-sev', choices=SEV_ORDER)
    ap.add_argument('--patch', action='store_true', help='inclut le controle des correctifs de securite en attente (plus long)')
    ap.add_argument('--server', help='agent : URL du serveur central (https://hote:8443)')
    ap.add_argument('--enroll-key', help='agent : cle d\'enrolement (ou variable HG_ENROLL_KEY)')
    ap.add_argument('--interval', type=int, default=300, help='agent : delai entre deux contacts (s)')
    ap.add_argument('--audit-every', type=float, default=24, help='agent : audit periodique (heures)')
    ap.add_argument('--ca-file', help='agent : CA du serveur (TLS)')
    ap.add_argument('--insecure', action='store_true', help='agent : tests uniquement (HTTP / TLS non verifie)')
    ap.add_argument('--once', action='store_true', help='agent : un seul cycle puis sortie')
    ap.add_argument('--print-service', action='store_true', help='agent : affiche la config de service (systemd / schtasks)')
    ap.add_argument('--deep', action='store_true', help='controles approfondis (parcours des systemes de fichiers, plus long)')
    ap.add_argument('--workers', type=int, default=8, help='nombre de controles executes en parallele (defaut 8)')
    ap.add_argument('--level', type=int, choices=[1, 2], default=2, help='1 = socle essentiel, 2 = socle + durcissement renforce (defaut)')
    ap.add_argument('--assume-os', help=argparse.SUPPRESS)
    a = ap.parse_args()

    if a.command == 'selftest':
        errs, n = selftest()
        print('%d regles verifiees, %d anomalie(s)' % (n, len(errs)))
        for e_ in errs:
            print(' -', e_)
        return 1 if errs else 0
    if a.deep:
        RULES.extend(DEEP_RULES)
    if a.rules:
        for r in json.load(open(a.rules)):
            r.setdefault('impact', 'safe'), r.setdefault('note', ''), r.setdefault('manual', ''), r.setdefault('cat', 'Perso')
            RULES.append(r)
    if a.patch:
        RULES.extend(PATCH_RULES)
    if not os.path.isdir(a.out):
        os.makedirs(a.out)
    if a.command == 'consolidate':
        return consolidate(a.snapshot or a.out, a.out)
    if a.command == 'agent':
        return agent_loop(a)
    if a.command == 'schedule':
        return schedule_cmd(a.out)
    if a.command == 'export-gpo':
        return export_gpo([r for r in RULES if any(t.startswith('win') for t in r['os'])], a.out, a.include_impactful)
    plat = detect_platform(a.assume_os)
    PLAT['tags'] = plat['tags']
    rules = [r for r in RULES if set(r['os']) & plat['tags'] and r.get('level', 1) <= a.level]
    if a.only:
        ids = set(a.only.split(','))
        rules = [r for r in rules if r['id'] in ids]
    if a.min_sev:
        rules = [r for r in rules if SEV_ORDER.index(r['sev']) <= SEV_ORDER.index(a.min_sev)]
    if a.command == 'list-rules':
        for r in rules:
            print('%-32s %-8s %-9s N%d %s' % (r['id'], r['sev'], r['impact'], r.get('level', 1), r['title']))
        print('\n%d regles pour %s (niveau <= %d)' % (len(rules), plat['name'], a.level))
        return 0

    out = a.out
    CTX['out'] = out

    if a.command == 'rollback':
        snap = json.load(open(a.snapshot))
        for ent in reversed(snap['entries']):
            try:
                HANDLERS[ent['rule']['type']].restore(ent['rule'], ent['before'])
                print('[OK] restaure :', ent['id'])
            except Exception as e:
                print('[ERREUR] %s : %s' % (ent['id'], e))
        if CTX['reload_sshd']:
            run(['systemctl', 'reload', 'sshd'])
        return 0

    if not is_admin():
        print('[!] Execution sans droits administrateur/root : plusieurs controles seront NA/ERROR.', file=sys.stderr)
    host = socket.gethostname()
    stamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
    exc = load_exceptions(a.exceptions)
    ctx = detect_context(plat)
    t0 = time.time()

    def job(r):
        t1 = time.time()
        try:
            rec = audit_rule(r, ctx)
        except Exception as e_:
            rec = {'id': r['id'], 'title': r['title'], 'sev': r['sev'], 'cat': r.get('cat', ''), 'impact': r['impact'], 'expected': '', 'actual': 'erreur interne : %s' % e_,
                   'status': 'ERROR', 'note': '', 'manual': '', 'action': '', 'has_fix': False, 'mitre': [], 'risk': float(SEV_W[r['sev']]), 'level': r.get('level', 1),
                   'conf': 'high', 'why': '', 'iso': ''}
        rec['ms'] = int((time.time() - t1) * 1000)
        return rec

    with ThreadPoolExecutor(max_workers=max(1, a.workers)) as ex:
        recs = list(ex.map(job, rules))
    results, snap = [], []
    for r, rec in zip(rules, recs):
        apply_exceptions(rec, exc)
        if a.command == 'fix' and rec['status'] == 'FAIL':
            remediate(r, rec, a.apply, a.include_impactful, snap)
        results.append(rec)
        print('%-10s %-32s %s' % (rec['status'], r['id'], r['title']))
    if CTX['reload_sshd'] and a.apply:
        run(['systemctl', 'reload', 'sshd'])
    chains = eval_chains(results, plat['tags'], ctx)
    mode = 'audit' if a.command == 'audit' else ('fix --apply' if a.apply else 'fix (simulation)')
    meta = {'host': host, 'os': plat['name'], 'date': datetime.datetime.now().strftime('%Y-%m-%d %H:%M'), 'mode': mode, 'score': score(results), 'version': VERSION,
            'context': ctx, 'duration_s': round(time.time() - t0, 1), 'level': a.level}
    base = '%s_%s' % (host, stamp)
    dr = drift(out, host, results, stamp)
    write_reports(out, base, meta, results, waves(results), dr, chains)
    if snap:
        sp = os.path.join(out, base + '_snapshot.json')
        json.dump({'meta': meta, 'entries': snap}, open(sp, 'w'), indent=1)
        print('\nSnapshot de retour arriere :', sp)
    for c in chains:
        print('[SCENARIO %s] %s (risque %s) -> corriger d\'abord %s' % (c['sev'].upper(), c['name'], c['risk'], c['first']))
    print('\nScore : %s %%  |  %d controles en %s s (%d en parallele)  |  rapport : %s' % (meta['score'], len(results), meta['duration_s'], a.workers, os.path.join(out, base + '.html')))
    return 2 if any(x['status'] == 'FAIL' and x['sev'] in ('critical', 'high') for x in results) else 0


if __name__ == '__main__':
    sys.exit(main())
