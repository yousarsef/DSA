#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
HardenGuard Server - serveur central + console web (bibliotheque standard uniquement, Python 3.6+)

  python hardenguard_server.py --bind 0.0.0.0 --port 8443 --cert srv.crt --key srv.key

Au premier demarrage, la cle d'enrolement des agents et le mot de passe admin (utilisateur "admin")
sont generes et affiches UNE fois (ou fournis via --enroll-key / --admin-password / variables
HG_ENROLL_KEY / HG_ADMIN_PASSWORD). Seuls des hachages sont conserves dans <data>/server.json.

Securite de conception :
 - le serveur ne peut ordonner a un agent que 'audit' ou 'fix' (+ drapeaux booleens) : jamais de commande libre ;
   les regles de durcissement sont embarquees dans l'agent, pas envoyees par le serveur ;
 - jeton individuel par agent (haché en base) ; cle d'enrolement distincte du mot de passe admin ;
 - console : authentification Basic, en-tete anti-CSRF obligatoire sur les POST, CSP stricte (aucun script inline),
   toutes les donnees remontees par les agents sont echappees a l'affichage ;
 - toute action d'un administrateur est consignee dans le journal.
Utiliser TLS (--cert/--key) en production : sans TLS, mot de passe et jetons circulent en clair.
"""
from __future__ import print_function
import argparse, base64, csv, hashlib, hmac, io, json, os, re, secrets, socketserver, sqlite3, ssl, sys, time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

SEV_W = {'critical': 10, 'high': 7, 'medium': 4, 'low': 1}
STATUSES = set(['PASS', 'FAIL', 'NA', 'ERROR', 'EXCEPTION', 'REMEDIATED', 'INFO'])
MAX_BODY = 8 * 1024 * 1024
KEEP_RESULTS = 60
CFG = {}
OK_CACHE = {}

SCHEMA = """
CREATE TABLE IF NOT EXISTS agents(id TEXT PRIMARY KEY, host TEXT UNIQUE, os TEXT, ip TEXT, token_hash TEXT,
  first_seen INT, last_seen INT, interval_s INT DEFAULT 300, version TEXT);
CREATE TABLE IF NOT EXISTS results(id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id TEXT, ts INT, mode TEXT, score REAL,
  fails_ch INT, fails INT, cats TEXT, data TEXT);
CREATE INDEX IF NOT EXISTS ix_res ON results(agent_id, id);
CREATE TABLE IF NOT EXISTS tasks(id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id TEXT, action TEXT, apply INT, impactful INT,
  patch INT, status TEXT, created INT, done INT, actor TEXT);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT, ts INT, actor TEXT, action TEXT, target TEXT, detail TEXT);
"""


def now():
    return int(time.time())


def db():
    c = sqlite3.connect(CFG['db'], timeout=30)
    c.row_factory = sqlite3.Row
    return c


def sha(x):
    return hashlib.sha256(x.encode('utf-8')).hexdigest()


def log_event(c, actor, action, target='', detail=''):
    c.execute('INSERT INTO events(ts,actor,action,target,detail) VALUES(?,?,?,?,?)', (now(), actor, action, target, detail[:500]))


# ------------------------------------------------------------------ configuration
def load_config(a):
    os.makedirs(a.data, exist_ok=True)
    p = os.path.join(a.data, 'server.json')
    cfg = json.load(open(p)) if os.path.exists(p) else {}
    shown = []
    enroll = a.enroll_key or os.environ.get('HG_ENROLL_KEY')
    if not enroll and 'enroll_hash' not in cfg:
        enroll = secrets.token_urlsafe(18)
        shown.append(('Cle d\'enrolement des agents', enroll))
    if enroll:
        cfg['enroll_hash'] = sha(enroll)
    pw = a.admin_password or os.environ.get('HG_ADMIN_PASSWORD')
    if not pw and 'admin_hash' not in cfg:
        pw = secrets.token_urlsafe(14)
        shown.append(('Mot de passe admin (utilisateur: admin)', pw))
    if pw:
        salt = secrets.token_hex(16)
        cfg['admin_salt'] = salt
        cfg['admin_hash'] = hashlib.pbkdf2_hmac('sha256', pw.encode('utf-8'), salt.encode(), 200000).hex()
    with open(p, 'w') as f:
        json.dump(cfg, f)
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass
    for k, v in shown:
        print('*** %s : %s   (affiche une seule fois)' % (k, v))
    return cfg


def check_admin(header):
    if not header or not header.startswith('Basic '):
        return None
    key = sha(header)
    if OK_CACHE.get(key, 0) > time.time():
        return 'admin'
    try:
        user, pw = base64.b64decode(header[6:]).decode('utf-8').split(':', 1)
    except Exception:
        return None
    h = hashlib.pbkdf2_hmac('sha256', pw.encode('utf-8'), CFG['admin_salt'].encode(), 200000).hex()
    if user == 'admin' and hmac.compare_digest(h, CFG['admin_hash']):
        OK_CACHE[key] = time.time() + 300
        return 'admin'
    return None


# ---------------------------------------------------------------------- logique
def clip(v, n=500):
    return str(v)[:n] if v is not None else ''


def sanitize(results):
    out = []
    if not isinstance(results, list):
        return out
    for x in results[:1500]:
        if not isinstance(x, dict):
            continue
        sev = x.get('sev') if x.get('sev') in SEV_W else 'low'
        try:
            risk = float(x.get('risk', SEV_W[sev]))
        except (TypeError, ValueError):
            risk = float(SEV_W[sev])
        out.append({'id': clip(x.get('id'), 60), 'title': clip(x.get('title'), 200), 'sev': sev, 'cat': clip(x.get('cat'), 40),
                    'status': x.get('status') if x.get('status') in STATUSES else 'ERROR', 'actual': clip(x.get('actual')),
                    'expected': clip(x.get('expected')), 'impact': 'impactful' if x.get('impact') == 'impactful' else 'safe',
                    'action': clip(x.get('action')), 'note': clip(x.get('note'), 300) or clip(x.get('manual'), 300),
                    'has_fix': bool(x.get('has_fix')), 'risk': round(risk, 1), 'conf': 'medium' if x.get('conf') == 'medium' else 'high',
                    'why': clip(x.get('why'), 300), 'level': 2 if x.get('level') == 2 else 1,
                    'mitre': [clip(m, 16) for m in (x.get('mitre') or [])[:5]] if isinstance(x.get('mitre'), list) else []})
    return out


def summarize(results):
    tot = ok = 0
    cats = {}
    for x in results:
        if x['status'] in ('PASS', 'FAIL', 'REMEDIATED'):
            w = SEV_W[x['sev']]
            c = cats.setdefault(x['cat'], [0, 0])
            c[0] += w
            tot += w
            if x['status'] != 'FAIL':
                c[1] += w
                ok += w
    score = round(100.0 * ok / tot, 1) if tot else 100.0
    ch = sum(1 for x in results if x['status'] == 'FAIL' and x['sev'] in ('critical', 'high'))
    fails = sum(1 for x in results if x['status'] == 'FAIL')
    return score, ch, fails, dict((k, round(100.0 * v[1] / v[0])) for k, v in cats.items() if v[0])


def sanitize_chains(chains):
    out = []
    for c in (chains if isinstance(chains, list) else [])[:30]:
        if not isinstance(c, dict):
            continue
        try:
            risk = round(float(c.get('risk', 0)), 1)
        except (TypeError, ValueError):
            risk = 0.0
        out.append({'id': clip(c.get('id'), 40), 'name': clip(c.get('name'), 160), 'story': clip(c.get('story'), 500), 'sev': 'critical' if c.get('sev') == 'critical' else 'high',
                    'risk': risk, 'first': clip(c.get('first'), 60), 'fails': [clip(i, 60) for i in (c.get('fails') or [])[:20]] if isinstance(c.get('fails'), list) else [],
                    'mitre': [clip(m, 16) for m in (c.get('mitre') or [])[:6]] if isinstance(c.get('mitre'), list) else []})
    return out


def sanitize_ctx(ctx):
    out = {}
    if isinstance(ctx, dict):
        for k, v in list(ctx.items())[:30]:
            if isinstance(v, bool):
                out[clip(k, 30)] = v
            elif isinstance(v, (str, int, float)):
                out[clip(k, 30)] = clip(v, 80)
            elif isinstance(v, list):
                out[clip(k, 30)] = [clip(i, 40) for i in v[:15]]
    return out


def latest(c, aid):
    return c.execute('SELECT * FROM results WHERE agent_id=? ORDER BY id DESC LIMIT 1', (aid,)).fetchone()


def agent_row(c, a):
    r = latest(c, a['id'])
    off = max(a['interval_s'] or 300, 60) * 3
    return {'id': a['id'], 'host': a['host'], 'os': a['os'], 'ip': a['ip'], 'last_seen': a['last_seen'], 'first_seen': a['first_seen'],
            'online': (now() - (a['last_seen'] or 0)) < off, 'version': a['version'],
            'score': r['score'] if r else None, 'fails_ch': r['fails_ch'] if r else None, 'fails': r['fails'] if r else None,
            'last_audit': r['ts'] if r else None, 'mode': r['mode'] if r else None}


def fleet(c):
    ags = c.execute('SELECT * FROM agents ORDER BY host').fetchall()
    rows = [agent_row(c, a) for a in ags]
    scored = [r for r in rows if r['score'] is not None]
    top, heat, cats, chs = {}, [], set(), {}
    for a in ags:
        r = latest(c, a['id'])
        if not r:
            continue
        cs = json.loads(r['cats'])
        cats.update(cs.keys())
        heat.append({'id': a['id'], 'host': a['host'], 'cats': cs})
        for ch in json.loads(r['chains'] or '[]'):
            t = chs.setdefault(ch['id'], {'id': ch['id'], 'name': ch['name'], 'sev': ch['sev'], 'risk': 0, 'count': 0, 'hosts': []})
            t['count'] += 1
            t['risk'] = max(t['risk'], ch['risk'])
            t['hosts'].append(a['host'])
        for x in json.loads(r['data']):
            if x['status'] == 'FAIL':
                t = top.setdefault(x['id'], {'id': x['id'], 'title': x['title'], 'sev': x['sev'], 'risk': x['risk'], 'count': 0})
                t['count'] += 1
    tl = sorted(top.values(), key=lambda t: -(t['risk'] * t['count']))[:20]
    return {'agents': len(rows), 'online': sum(1 for r in rows if r['online']), 'no_data': len(rows) - len(scored),
            'avg': round(sum(r['score'] for r in scored) / len(scored), 1) if scored else 0,
            'fails_ch': sum(r['fails_ch'] or 0 for r in scored), 'top': tl, 'heat': heat, 'cats': sorted(cats),
            'chains': sorted(chs.values(), key=lambda t: -(t['risk'] * t['count']))[:10]}


def csv_safe(v):
    s = str(v)
    return "'" + s if s[:1] in ('=', '+', '-', '@', '\t', '\r') else s


# ------------------------------------------------------------------------ HTTP
INDEX = u"""<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>HardenGuard - Console</title><link rel="stylesheet" href="/static/app.css"></head><body>
<header><h1>HardenGuard</h1><nav><a href="#/">Parc</a><a href="#/events">Journal</a></nav></header>
<main id="app">Chargement...</main><div id="toast"></div><script src="/static/app.js"></script></body></html>"""

CSS = r"""
body{font-family:Segoe UI,Arial,sans-serif;margin:0;background:#f4f6f8;color:#1c2733}
header{background:#12263f;color:#fff;padding:12px 24px;display:flex;align-items:center;gap:28px}
header h1{margin:0;font-size:20px}nav a{color:#bcd;margin-right:16px;text-decoration:none}nav a:hover{color:#fff}
main{padding:18px 24px}.cards{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:16px}
.card{background:#fff;border-radius:8px;padding:12px 18px;box-shadow:0 1px 3px rgba(0,0,0,.12);min-width:120px}.card b{display:block;font-size:26px}
.box{background:#fff;border-radius:8px;padding:12px 16px;margin-bottom:14px;box-shadow:0 1px 3px rgba(0,0,0,.12);overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{padding:6px 8px;border-bottom:1px solid #e3e8ee;text-align:left;vertical-align:top}
th{background:#e9eef4}tr.click{cursor:pointer}tr.click:hover{background:#f0f5fb}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-bottom:8px}
button{border:1px solid #12263f;background:#12263f;color:#fff;border-radius:6px;padding:6px 12px;cursor:pointer;font-size:13px}
button.alt{background:#fff;color:#12263f}button.warn{background:#b00020;border-color:#b00020}button.on{background:#12263f;color:#fff}
input,select{padding:5px 8px;border:1px solid #9ab;border-radius:6px}
.pill{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;color:#fff}.on-l{background:#1a7f37}.off-l{background:#888}
.s-critical{color:#b00020;font-weight:700}.s-high{color:#d4560b;font-weight:700}.s-medium{color:#b58900}.s-low{color:#4a6}
.PASS,.REMEDIATED{color:#1a7f37;font-weight:700}.FAIL{color:#b00020;font-weight:700}.EXCEPTION{color:#6a4fb3}.INFO{color:#2a6fb0}.NA,.ERROR{color:#777}
.hm td{text-align:center;color:#fff;font-weight:600}.hm td:first-child{color:#1c2733;text-align:left;font-weight:400}
.bar{display:inline-block;width:80px;height:8px;background:#e3e8ee;border-radius:4px;vertical-align:middle;margin-right:6px}.bar i{display:block;height:8px;border-radius:4px}
small{color:#667}#toast{position:fixed;bottom:18px;right:18px;background:#12263f;color:#fff;padding:10px 16px;border-radius:8px;display:none}
#toast.show{display:block}#toast.bad{background:#b00020}
"""

JS = r'''
(function(){
'use strict';
var $=function(s){return document.querySelector(s)};
function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]})}
function col(s){return s>=80?'#1a7f37':(s>=60?'#d4890b':'#b00020')}
function ago(ts){if(!ts)return '-';var s=Math.floor(Date.now()/1000-ts);if(s<90)return s+' s';if(s<5400)return Math.round(s/60)+' min';if(s<172800)return Math.round(s/3600)+' h';return Math.round(s/86400)+' j'}
function dt(ts){return ts?new Date(ts*1000).toLocaleString('fr-FR'):'-'}
function toast(m,bad){var t=$('#toast');t.textContent=m;t.className='show'+(bad?' bad':'');setTimeout(function(){t.className=''},4500)}
async function api(path,body){
  var o={headers:{'X-Requested-With':'HardenGuard'}};
  if(body!==undefined){o.method='POST';o.body=JSON.stringify(body);o.headers['Content-Type']='application/json'}
  var r=await fetch(path,o),t=await r.text();
  if(!r.ok)throw new Error(t||r.status);
  return t?JSON.parse(t):{};
}
function card(l,v,c){return '<div class="card">'+esc(l)+'<b'+(c?' style="color:'+c+'"':'')+'>'+esc(v)+'</b></div>'}
function bar(s){return s==null?'-':'<span class="bar"><i style="width:'+Math.round(s)+'%;background:'+col(s)+'"></i></span><b style="color:'+col(s)+'">'+s+' %</b>'}
var app=$('#app');

async function viewFleet(){
  var d=await Promise.all([api('/api/agents'),api('/api/fleet')]),ag=d[0].agents,fl=d[1];
  var h='<div class="cards">'+card('Machines',fl.agents)+card('En ligne',fl.online)+card('Score moyen',fl.avg+' %',col(fl.avg))+card('Ecarts critiques/eleves',fl.fails_ch)+card('Sans rapport',fl.no_data)+'</div>';
  h+='<div class="box"><div class="row"><b>Parc</b><input id="flt" placeholder="Filtrer (nom, OS)..."><button id="b-audit">Auditer tout le parc</button><button class="alt" id="b-sim">Simuler les corrections (parc)</button><button class="warn" id="b-apply">Appliquer les corrections (parc)...</button><a href="/api/export.csv">Export CSV des ecarts</a></div>';
  h+='<table id="tb"><tr><th>Machine</th><th>OS</th><th>Score</th><th>Critiques/eleves</th><th>Dernier audit</th><th>Vu</th><th>Etat</th></tr>';
  ag.forEach(function(a){h+='<tr class="click" data-id="'+esc(a.id)+'"><td>'+esc(a.host)+'<br><small>'+esc(a.ip)+'</small></td><td>'+esc(a.os)+'</td><td>'+bar(a.score)+'</td><td>'+(a.fails_ch==null?'-':esc(a.fails_ch))+'</td><td>'+ago(a.last_audit)+'</td><td>'+ago(a.last_seen)+'</td><td><span class="pill '+(a.online?'on-l':'off-l')+'">'+(a.online?'en ligne':'hors ligne')+'</span></td></tr>'});
  h+='</table></div>';
  if(fl.heat.length){
    h+='<div class="box"><b>Carte de chaleur (score par categorie)</b><table class="hm"><tr><th>Machine</th>'+fl.cats.map(function(c){return '<th>'+esc(c)+'</th>'}).join('')+'</tr>';
    fl.heat.forEach(function(r){h+='<tr><td>'+esc(r.host)+'</td>'+fl.cats.map(function(c){var s=r.cats[c];return s==null?'<td style="background:#999">-</td>':'<td style="background:'+col(s)+'">'+s+'</td>'}).join('')+'</tr>'});
    h+='</table></div>';
  }
  if(fl.top.length){
    h+='<div class="box"><b>Top des ecarts (risque x machines)</b><table><tr><th>ID</th><th>Controle</th><th>Sev.</th><th>Risque</th><th>Machines</th></tr>';
    fl.top.forEach(function(t){h+='<tr><td>'+esc(t.id)+'</td><td>'+esc(t.title)+'</td><td class="s-'+esc(t.sev)+'">'+esc(t.sev)+'</td><td>'+esc(t.risk)+'</td><td>'+esc(t.count)+'</td></tr>'});
    h+='</table></div>';
  }
  if(fl.chains&&fl.chains.length){
    h+='<div class="box" style="border-left:4px solid #b00020"><b>Scenarios d\'attaque exposes sur le parc</b><table><tr><th>Scenario</th><th>Sev.</th><th>Risque</th><th>Machines</th></tr>';
    fl.chains.forEach(function(c){h+='<tr><td>'+esc(c.name)+'</td><td class="s-'+esc(c.sev)+'">'+esc(c.sev)+'</td><td>'+esc(c.risk)+'</td><td>'+esc(c.count)+' <small>('+esc(c.hosts.slice(0,5).join(', '))+(c.hosts.length>5?' ...':'')+')</small></td></tr>'});
    h+='</table></div>';
  }
  app.innerHTML=h;
  $('#flt').addEventListener('input',function(){var q=this.value.toLowerCase();document.querySelectorAll('#tb tr.click').forEach(function(r){r.style.display=r.textContent.toLowerCase().indexOf(q)>-1?'':'none'})});
  $('#tb').addEventListener('click',function(e){var tr=e.target.closest('tr.click');if(tr)location.hash='#/agent/'+tr.dataset.id});
  async function bulk(body,msg){try{var r=await api('/api/tasks',body);toast(msg+' : '+r.created+' tache(s) creee(s)')}catch(x){toast(x.message,true)}}
  $('#b-audit').addEventListener('click',function(){if(confirm('Lancer un audit sur tout le parc ?'))bulk({agent_ids:'all',action:'audit'},'Audit')});
  $('#b-sim').addEventListener('click',function(){if(confirm('Lancer une SIMULATION de correction sur tout le parc ?'))bulk({agent_ids:'all',action:'fix',apply:false},'Simulation')});
  $('#b-apply').addEventListener('click',function(){var v=prompt('ATTENTION : applique les corrections SURES sur tout le parc.\nTapez APPLIQUER pour confirmer.');if(v==='APPLIQUER')bulk({agent_ids:'all',action:'fix',apply:true,confirm:'APPLIQUER'},'Correction')});
}

async function viewAgent(id){
  var d=await api('/api/agents/'+encodeURIComponent(id)),a=d.agent,L=d.latest;
  var h='<div class="row"><a href="#/">&larr; Parc</a></div><div class="box"><div class="row"><h2 style="margin:0">'+esc(a.host)+'</h2><span class="pill '+(a.online?'on-l':'off-l')+'">'+(a.online?'en ligne':'hors ligne')+'</span></div>';
  h+='<small>'+esc(a.os)+' - '+esc(a.ip)+' - agent '+esc(a.version)+' - vu il y a '+ago(a.last_seen)+'</small>';
  h+='<div class="row" style="margin-top:10px"><button data-act="audit">Auditer</button><button class="alt" data-act="sim">Simuler les corrections</button><button class="warn" data-act="apply">Appliquer (sures)</button><button class="warn" data-act="applyimp">Appliquer (+ impact potentiel)</button><button class="alt" data-act="delete">Retirer l\'agent</button><a href="/api/export.csv?agent='+encodeURIComponent(a.id)+'">Export CSV</a></div></div>';
  if(L){
    h+='<div class="cards">'+card('Score',L.score+' %',col(L.score))+card('Ecarts',L.fails)+card('Critiques/eleves',L.fails_ch)+card('Dernier audit',ago(L.ts))+'</div>';
    if(L.ctx&&(L.ctx.roles||[]).length||L.ctx&&L.ctx.domain_name){h+='<div class="box"><b>Contexte detecte</b> : roles '+esc((L.ctx.roles||[]).join(', ')||'non determines')+(L.ctx.domain_name?' - domaine '+esc(L.ctx.domain_name):'')+'</div>'}
    if(L.chains&&L.chains.length){
      h+='<div class="box" style="border-left:4px solid #b00020"><b>Scenarios d\'attaque exposes ('+L.chains.length+')</b>';
      L.chains.forEach(function(c){h+='<p><b class="s-'+esc(c.sev)+'">['+esc(c.sev)+']</b> <b>'+esc(c.name)+'</b> <small>(risque '+esc(c.risk)+' - '+esc((c.mitre||[]).join(' '))+')</small><br>'+esc(c.story)+'<br><small>Regles en ecart : '+esc((c.fails||[]).join(', '))+'. <b>A corriger en premier : '+esc(c.first)+'</b></small></p>'});
      h+='</div>';
    }
    var hs=d.history;
    if(hs.length>1){var w=300,ht=50,pts=hs.map(function(p,i){return (i*w/(hs.length-1)).toFixed(1)+','+(ht-p.score*ht/100).toFixed(1)}).join(' ');
      h+='<div class="box"><b>Evolution du score</b><br><svg width="'+w+'" height="'+ht+'" style="overflow:visible"><polyline fill="none" stroke="#12263f" stroke-width="2" points="'+pts+'"/></svg></div>'}
    h+='<div class="box"><div class="row"><b>Controles</b><select id="fs"><option value="">Tous statuts</option><option>FAIL</option><option>PASS</option><option>REMEDIATED</option><option>NA</option><option>ERROR</option><option>EXCEPTION</option><option>INFO</option></select><input id="fq" placeholder="Filtrer..."></div><table id="rt"></table></div>';
  } else h+='<div class="box">Aucun rapport recu. Lancez un audit.</div>';
  h+='<div class="box"><b>Taches</b><table><tr><th>#</th><th>Action</th><th>Etat</th><th>Creee</th><th>Terminee</th><th>Par</th></tr>';
  d.tasks.forEach(function(t){h+='<tr><td>'+esc(t.id)+'</td><td>'+esc(t.action)+(t.action==='fix'?(t.apply?' (applique'+(t.impactful?' + impactantes':'')+')':' (simulation)'):'')+'</td><td>'+esc(t.status)+'</td><td>'+dt(t.created)+'</td><td>'+dt(t.done)+'</td><td>'+esc(t.actor)+'</td></tr>'});
  h+='</table></div>';
  app.innerHTML=h;
  function draw(){
    if(!L)return;var s=$('#fs').value,q=$('#fq').value.toLowerCase(),r='<tr><th>ID</th><th>Sev.</th><th>Risque</th><th>Controle</th><th>Statut</th><th>Constate</th><th>Attendu</th><th>MITRE</th><th>Action</th></tr>';
    L.results.forEach(function(x){if(s&&x.status!==s)return;var line=(x.id+x.title+x.cat+x.actual).toLowerCase();if(q&&line.indexOf(q)<0)return;
      r+='<tr><td>'+esc(x.id)+'</td><td class="s-'+esc(x.sev)+'">'+esc(x.sev)+'</td><td>'+esc(x.risk)+'</td><td>'+esc(x.title)+'<br><small>'+esc(x.note)+'</small><br><small><i>'+esc(x.why)+'</i></small></td><td class="'+esc(x.status)+'">'+esc(x.status)+'</td><td>'+esc(x.actual)+'</td><td>'+esc(x.expected)+'</td><td>'+esc(x.mitre.join(' '))+'</td><td>'+esc(x.action||(x.has_fix?(x.impact==='impactful'?'auto (impact)':'auto'):'manuelle'))+'</td></tr>'});
    $('#rt').innerHTML=r;
  }
  if(L){$('#fs').value='FAIL';$('#fs').addEventListener('change',draw);$('#fq').addEventListener('input',draw);draw()}
  document.querySelectorAll('button[data-act]').forEach(function(b){b.addEventListener('click',async function(){
    var act=b.dataset.act,body={action:'audit'},ok=true;
    if(act==='sim')body={action:'fix',apply:false};
    if(act==='apply')ok=confirm('Appliquer les corrections SURES sur '+a.host+' ?\nUn instantane de retour arriere sera cree sur la machine.'),body={action:'fix',apply:true};
    if(act==='applyimp')ok=confirm('Appliquer TOUTES les corrections, y compris celles a impact potentiel, sur '+a.host+' ?\nAssurez-vous d\'avoir teste en pilote.'),body={action:'fix',apply:true,impactful:true};
    if(act==='delete'){if(confirm('Retirer '+a.host+' de la console (historique supprime) ?')){try{await api('/api/agents/'+encodeURIComponent(a.id)+'/delete',{});location.hash='#/'}catch(x){toast(x.message,true)}}return}
    if(!ok)return;
    try{await api('/api/agents/'+encodeURIComponent(a.id)+'/tasks',body);toast('Tache envoyee : execution au prochain contact de l\'agent');route()}catch(x){toast(x.message,true)}
  })});
}

async function viewEvents(){
  var d=await api('/api/events'),h='<div class="box"><b>Journal d\'administration</b><table><tr><th>Date</th><th>Acteur</th><th>Action</th><th>Cible</th><th>Detail</th></tr>';
  d.events.forEach(function(e){h+='<tr><td>'+dt(e.ts)+'</td><td>'+esc(e.actor)+'</td><td>'+esc(e.action)+'</td><td>'+esc(e.target)+'</td><td>'+esc(e.detail)+'</td></tr>'});
  app.innerHTML=h+'</table></div>';
}

async function route(){
  var h=location.hash||'#/';
  try{
    if(h.indexOf('#/agent/')===0)await viewAgent(decodeURIComponent(h.slice(8)));
    else if(h==='#/events')await viewEvents();
    else await viewFleet();
  }catch(e){app.innerHTML='<div class="box">Erreur : '+esc(e.message)+'</div>'}
}
window.addEventListener('hashchange',route);
setInterval(function(){var t=document.activeElement&&document.activeElement.tagName;if(t!=='INPUT'&&t!=='SELECT')route()},30000);
route();
})();
'''


class Srv(socketserver.ThreadingMixIn, HTTPServer):
    daemon_threads = True


class H(BaseHTTPRequestHandler):
    server_version = 'HardenGuard'
    sys_version = ''

    def log_message(self, fmt, *args):
        sys.stderr.write('%s %s\n' % (self.address_string(), fmt % args))

    def _send(self, code, body, ctype='application/json; charset=utf-8', extra=None):
        if not isinstance(body, bytes):
            body = body.encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Security-Policy', "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj))

    def _body(self):
        n = int(self.headers.get('Content-Length') or 0)
        if n > MAX_BODY:
            raise ValueError('corps trop volumineux')
        raw = self.rfile.read(n) if n else b'{}'
        d = json.loads(raw.decode('utf-8') or '{}')
        if not isinstance(d, dict):
            raise ValueError('JSON objet attendu')
        return d

    def _admin(self, post=False):
        who = check_admin(self.headers.get('Authorization'))
        if not who:
            time.sleep(1)
            self._send(401, '{"error":"auth"}', extra={'WWW-Authenticate': 'Basic realm="HardenGuard", charset="UTF-8"'})
            return None
        if post and (self.headers.get('X-Requested-With') != 'HardenGuard' or 'application/json' not in (self.headers.get('Content-Type') or '')):
            self._json(403, {'error': 'en-tete anti-CSRF manquant'})
            return None
        return who

    def _agent(self, c):
        h = self.headers.get('Authorization') or ''
        if h.startswith('Bearer '):
            a = c.execute('SELECT * FROM agents WHERE token_hash=?', (sha(h[7:]),)).fetchone()
            if a:
                return a
        time.sleep(1)
        self._json(401, {'error': 'jeton invalide'})
        return None

    # ----------------------------------------------------------------- GET
    def do_GET(self):
        u = urlparse(self.path)
        p = u.path
        try:
            if p == '/healthz':
                return self._json(200, {'ok': True})
            who = self._admin()
            if not who:
                return
            if p in ('/', '/index.html'):
                return self._send(200, INDEX, 'text/html; charset=utf-8')
            if p == '/static/app.js':
                return self._send(200, JS, 'application/javascript; charset=utf-8')
            if p == '/static/app.css':
                return self._send(200, CSS, 'text/css; charset=utf-8')
            c = db()
            try:
                if p == '/api/agents':
                    return self._json(200, {'agents': [agent_row(c, a) for a in c.execute('SELECT * FROM agents ORDER BY host')]})
                if p == '/api/fleet':
                    return self._json(200, fleet(c))
                if p == '/api/events':
                    return self._json(200, {'events': [dict(r) for r in c.execute('SELECT * FROM events ORDER BY id DESC LIMIT 300')]})
                m = re.match(r'^/api/agents/([0-9a-f]{16})$', p)
                if m:
                    a = c.execute('SELECT * FROM agents WHERE id=?', (m.group(1),)).fetchone()
                    if not a:
                        return self._json(404, {'error': 'inconnu'})
                    r = latest(c, a['id'])
                    L = {'ts': r['ts'], 'score': r['score'], 'fails': r['fails'], 'fails_ch': r['fails_ch'], 'mode': r['mode'], 'chains': json.loads(r['chains'] or '[]'), 'ctx': json.loads(r['ctx'] or '{}'),
                         'results': sorted(json.loads(r['data']), key=lambda x: (x['status'] != 'FAIL', -x['risk'], x['id']))} if r else None
                    hist = [{'ts': x['ts'], 'score': x['score']} for x in c.execute('SELECT ts,score FROM results WHERE agent_id=? ORDER BY id DESC LIMIT 40', (a['id'],))][::-1]
                    tasks = [dict(t) for t in c.execute('SELECT * FROM tasks WHERE agent_id=? ORDER BY id DESC LIMIT 15', (a['id'],))]
                    return self._json(200, {'agent': agent_row(c, a), 'latest': L, 'history': hist, 'tasks': tasks})
                if p == '/api/export.csv':
                    q = parse_qs(u.query).get('agent', [None])[0]
                    buf = io.StringIO()
                    w = csv.writer(buf, delimiter=';')
                    w.writerow(['Machine', 'ID', 'Severite', 'Risque', 'Categorie', 'Controle', 'Constate', 'Attendu', 'MITRE', 'Action'])
                    for a in c.execute('SELECT * FROM agents ORDER BY host').fetchall():
                        if q and a['id'] != q:
                            continue
                        r = latest(c, a['id'])
                        for x in (json.loads(r['data']) if r else []):
                            if x['status'] == 'FAIL':
                                w.writerow([csv_safe(v) for v in (a['host'], x['id'], x['sev'], x['risk'], x['cat'], x['title'], x['actual'], x['expected'], ' '.join(x['mitre']), x['action'])])
                    return self._send(200, u'\ufeff' + buf.getvalue(), 'text/csv; charset=utf-8',
                                      {'Content-Disposition': 'attachment; filename="hardenguard_ecarts.csv"'})
            finally:
                c.close()
            self._json(404, {'error': 'not found'})
        except Exception as e:
            self.log_message('ERREUR GET %s : %s', p, e)
            self._json(500, {'error': 'erreur interne'})

    # ---------------------------------------------------------------- POST
    def do_POST(self):
        p = urlparse(self.path).path
        try:
            if p.startswith('/api/agent/'):
                return self._post_agent(p)
            who = self._admin(post=True)
            if not who:
                return
            d = self._body()
            c = db()
            try:
                m = re.match(r'^/api/agents/([0-9a-f]{16})/tasks$', p)
                if m or p == '/api/tasks':
                    action = d.get('action')
                    if action not in ('audit', 'fix'):
                        return self._json(400, {'error': 'action invalide'})
                    apply_, imp, patch = bool(d.get('apply')) and action == 'fix', bool(d.get('impactful')) and action == 'fix', bool(d.get('patch'))
                    if m:
                        ids = [m.group(1)]
                    elif d.get('agent_ids') == 'all':
                        ids = [r['id'] for r in c.execute('SELECT id FROM agents')]
                    else:
                        ids = [i for i in (d.get('agent_ids') or []) if isinstance(i, str) and re.match(r'^[0-9a-f]{16}$', i)]
                    if apply_ and not m and d.get('confirm') != 'APPLIQUER':
                        return self._json(400, {'error': 'confirmation requise pour une correction en masse'})
                    n = 0
                    for i in ids:
                        a = c.execute('SELECT host FROM agents WHERE id=?', (i,)).fetchone()
                        if not a:
                            continue
                        c.execute('INSERT INTO tasks(agent_id,action,apply,impactful,patch,status,created,actor) VALUES(?,?,?,?,?,?,?,?)',
                                  (i, action, int(apply_), int(imp), int(patch), 'pending', now(), who))
                        log_event(c, who, 'task:%s%s%s' % (action, ' apply' if apply_ else '', ' +impactful' if imp else ''), a['host'])
                        n += 1
                    c.commit()
                    return self._json(200, {'created': n})
                m = re.match(r'^/api/agents/([0-9a-f]{16})/delete$', p)
                if m:
                    a = c.execute('SELECT host FROM agents WHERE id=?', (m.group(1),)).fetchone()
                    if a:
                        for t in ('results', 'tasks'):
                            c.execute('DELETE FROM %s WHERE agent_id=?' % t, (m.group(1),))
                        c.execute('DELETE FROM agents WHERE id=?', (m.group(1),))
                        log_event(c, who, 'agent:delete', a['host'])
                        c.commit()
                    return self._json(200, {'ok': True})
            finally:
                c.close()
            self._json(404, {'error': 'not found'})
        except ValueError as e:
            self._json(400, {'error': str(e)})
        except Exception as e:
            self.log_message('ERREUR POST %s : %s', p, e)
            self._json(500, {'error': 'erreur interne'})

    def _post_agent(self, p):
        d = self._body()
        c = db()
        try:
            if p == '/api/agent/register':
                if not hmac.compare_digest(sha(str(d.get('enroll_key', ''))), CFG['enroll_hash']):
                    time.sleep(1)
                    return self._json(403, {'error': 'cle d\'enrolement invalide'})
                host = clip(d.get('host'), 100)
                if not host:
                    return self._json(400, {'error': 'host requis'})
                token = secrets.token_urlsafe(32)
                old = c.execute('SELECT id FROM agents WHERE host=?', (host,)).fetchone()
                aid = old['id'] if old else secrets.token_hex(8)
                if old:
                    c.execute('UPDATE agents SET token_hash=?, os=?, ip=?, last_seen=? WHERE id=?', (sha(token), clip(d.get('os'), 100), clip(d.get('ip'), 64), now(), aid))
                else:
                    c.execute('INSERT INTO agents(id,host,os,ip,token_hash,first_seen,last_seen) VALUES(?,?,?,?,?,?,?)',
                              (aid, host, clip(d.get('os'), 100), clip(d.get('ip'), 64), sha(token), now(), now()))
                log_event(c, 'agent', 'agent:enroll' if not old else 'agent:re-enroll', host)
                c.commit()
                return self._json(200, {'agent_id': aid, 'token': token})
            a = self._agent(c)
            if not a:
                return
            if p == '/api/agent/checkin':
                try:
                    iv = max(30, min(int(d.get('interval', 300)), 86400))
                except (TypeError, ValueError):
                    iv = 300
                c.execute('UPDATE agents SET last_seen=?, os=?, ip=?, interval_s=?, version=? WHERE id=?',
                          (now(), clip(d.get('os'), 100), clip(d.get('ip'), 64), iv, clip(d.get('version'), 20), a['id']))
                rows = c.execute("SELECT * FROM tasks WHERE agent_id=? AND status='pending' ORDER BY id LIMIT 5", (a['id'],)).fetchall()
                for t in rows:
                    c.execute("UPDATE tasks SET status='running' WHERE id=?", (t['id'],))
                c.commit()
                return self._json(200, {'tasks': [{'id': t['id'], 'action': t['action'], 'apply': bool(t['apply']),
                                                   'impactful': bool(t['impactful']), 'patch': bool(t['patch'])} for t in rows]})
            if p == '/api/agent/report':
                meta = d.get('meta') if isinstance(d.get('meta'), dict) else {}
                res = sanitize(d.get('results'))
                score, ch, fails, cats = summarize(res)
                c.execute('INSERT INTO results(agent_id,ts,mode,score,fails_ch,fails,cats,data,chains,ctx) VALUES(?,?,?,?,?,?,?,?,?,?)',
                          (a['id'], now(), clip(meta.get('mode'), 40), score, ch, fails, json.dumps(cats), json.dumps(res),
                           json.dumps(sanitize_chains(d.get('chains'))), json.dumps(sanitize_ctx(d.get('context') or meta.get('context')))))
                c.execute('DELETE FROM results WHERE agent_id=? AND id NOT IN (SELECT id FROM results WHERE agent_id=? ORDER BY id DESC LIMIT ?)', (a['id'], a['id'], KEEP_RESULTS))
                tid = d.get('task_id')
                if isinstance(tid, int):
                    c.execute("UPDATE tasks SET status=?, done=? WHERE id=? AND agent_id=?", ('done', now(), tid, a['id']))
                c.commit()
                return self._json(200, {'ok': True, 'score': score})
            self._json(404, {'error': 'not found'})
        finally:
            c.close()


def main():
    ap = argparse.ArgumentParser(description='HardenGuard Server')
    ap.add_argument('--bind', default='127.0.0.1')
    ap.add_argument('--port', type=int, default=8443)
    ap.add_argument('--data', default='hg_server_data')
    ap.add_argument('--cert')
    ap.add_argument('--key')
    ap.add_argument('--enroll-key')
    ap.add_argument('--admin-password')
    a = ap.parse_args()
    CFG.update(load_config(a))
    CFG['db'] = os.path.join(a.data, 'hardenguard.db')
    c = sqlite3.connect(CFG['db'])
    c.executescript(SCHEMA)
    for col in ('chains', 'ctx'):  # migration depuis la v1.1
        try:
            c.execute('ALTER TABLE results ADD COLUMN %s TEXT' % col)
        except sqlite3.OperationalError:
            pass
    c.commit()
    c.close()
    srv = Srv((a.bind, a.port), H)
    scheme = 'http'
    if a.cert and a.key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER) if hasattr(ssl, 'PROTOCOL_TLS_SERVER') else ssl.SSLContext(ssl.PROTOCOL_SSLv23)
        ctx.load_cert_chain(a.cert, a.key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        scheme = 'https'
    else:
        print('[!] SANS TLS : a reserver aux tests. Fournir --cert et --key en production.')
    print('Console : %s://%s:%d/  (utilisateur: admin)' % (scheme, a.bind, a.port))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print('\nArret.')


if __name__ == '__main__':
    main()
