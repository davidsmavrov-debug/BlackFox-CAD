import math,json,csv,re,collections
from pathlib import Path
import generate_standardized as g
from gost_html import read
P=Path(__file__).parent
def table(n):return [[c[0] for c in row] for row in read(P/'gost-extra-inputs'/(n+'.html'))[0]][1:]
def f(v):return float(v.strip().replace(' ','').replace(',','.').strip('()*'))
def fmt(v):return f'{v:.9g}'
def nname(*vals):return 'x'.join(fmt(v) for v in vals)
def add(fam,name,std,rings,dims,ref=None,tol=.03,note=''):
 return g.add('GOST · '+fam,name,std,rings,dims,'MetalGuide numerical standard table',ref,tol,note)
def attempt(fam,row,fn):
 try:fn(row)
 except Exception as e:g.skipped.append((fam,row,str(e)))
def beam(row):
 name=row[0];h,b,tw,tf,r,a,m=map(f,row[1:])
 tapered='У' in name
 family='I/H Tapered' if tapered else 'I/H '+('Additional' if 'Д' in name else 'Column' if 'К' in name else 'Wide Flange' if 'Ш' in name else 'Bearing Pile' if 'С' in name else 'Normal')
 add(family,name,'GOST 35087-2024',g.ibeam(h,b,tw,tf,r,.087 if tapered else 0),dict(h=h,b=b,tw=tw,tf=tf,r=r),a*100,.035,'Nominal 8.7% flange taper for type У' if tapered else '')
for row in table('beams2024'):attempt('I/H',row,beam)
def channel(row,kind):
 name=row[0];h,b,tw,tf,R=map(f,row[1:6]);r=f(row[6]) if row[6] not in ('–','-','—','') else 0
 slope=(f(row[7])/100 if row[7] not in ('–','-','—','') else 0) if kind=='other' else (.08 if kind=='u' else 0)
 area=f(row[8 if kind=='other' else 7])*100
 family='Channels '+('Tapered' if 'У' in name else 'Special' if 'С' in name else 'Light' if 'Л' in name else 'Economical' if 'Э' in name else 'Parallel')
 add(family,name,'GOST 8240-97',g.channel(h,b,tw,tf,R,slope,r),dict(h=h,b=b,tw=tw,tf=tf,r=R,toe=r,slope=slope),area,.045,'Flange slope nominal; rounded toes and root.')
for n,k in [('shveller-p','p'),('shveller-u','u'),('shveller-e-l-s','other')]:
 for row in table(n):attempt(n,row,lambda row:channel(row,k))
def hotangle(row,equal):
 if equal:b,t,R,r,a,m=map(f,row[2:]);B=b;std='GOST 8509-93'
 else:B,b,t,R,r,a,m=map(f,row[2:]);std='GOST 8510-86'
 add('Hot Rolled Angles '+('Equal' if equal else 'Unequal'),nname(B,b,t),std,g.angle(B,b,t,R,r),dict(a=B,b=b,t=t,r=R,toe=r),a*100,.03)
for n,eq in [('ugolok-ravnopolochnyj',True),('ugolok-neravnopolochnyj',False)]:
 for row in table(n):attempt(n,row,lambda row:hotangle(row,eq))
def tube(row):
 h,b,t,R,a,m=map(f,row[1:]);assert R>t
 add('SHS' if h==b else 'RHS',nname(h,b,t),'GOST 30245-2003',g.tube(h,b,t,R,R-t),dict(h=h,b=b,t=t,ro=R,ri=R-t),a*100,.03)
for n in ('truba-profilnaya-kvadratnaya','truba-profilnaya-pryamougolnaya'):
 for row in table(n):attempt(n,row,tube)
def bent_channel(h,b,b1,t,R):
 pts=[(0,-h/2),(b,-h/2),(b,-h/2+t),(t,-h/2+t),(t,h/2-t),(b1,h/2-t),(b1,h/2),(0,h/2)]
 return [g.poly(pts,{0:R+t,3:R,4:R,7:R+t})]
def bent_angle(a,b,t,R):
 pts=[(0,0),(b,0),(b,t),(t,t),(t,a),(0,a)]
 return [g.poly(pts,{0:R+t,3:R})]
def bent_z(h,b,b1,t,R):
 pts=[(-b+t/2,-h/2),(t/2,-h/2),(t/2,h/2-t),(b1-t/2,h/2-t),(b1-t/2,h/2),(-t/2,h/2),(-t/2,-h/2+t),(-b+t/2,-h/2+t)]
 return [g.poly(pts,{1:R+t,2:R,5:R+t,6:R})]
def cb_channel(row,eq,z=False):
 if eq:h,b,t,R,a,m=map(f,row[2:]);b1=b
 else:h,b,b1,t,R,a,m=map(f,row[2:])
 std='GOST 13229-78' if z else 'GOST 8278-83' if eq else 'GOST 8281-80'
 kind='Cold Formed Z' if z else 'Cold Formed Channel '+('Equal' if eq else 'Unequal')
 name=nname(h,b,t) if b==b1 else nname(h,b,b1,t)
 # Same nominal section with distinct bend radii is a separate geometry.
 name+=f' R{fmt(R)}'
 add(kind,name,std,(bent_z if z else bent_channel)(h,b,b1,t,R),dict(h=h,b=max(b,b1),b1=b1,t=t,r=R),a*100,.04)
for n,eq,z in [('shveller-gnutyj',True,False),('shveller-gnutyj-neravnopolochnyj',False,False),('profil-z-gnutyj',False,True)]:
 for row in table(n):attempt(n,row,lambda row:cb_channel(row,eq,z))
def cb_angle(row,eq):
 if eq:b,t,R,a,m=map(f,row[2:]);B=b
 else:B,b,t,R,a,m=map(f,row[2:])
 add('Cold Formed Angles '+('Equal' if eq else 'Unequal'),nname(B,b,t)+f' R{fmt(R)}','GOST 19771-93' if eq else 'GOST 19772-93',bent_angle(B,b,t,R),dict(a=B,b=b,t=t,r=R),a*100,.04)
for n,eq in [('ugolok-gnutyj-ravnopolochnyj',True),('ugolok-gnutyj-neravnopolochnyj',False)]:
 for row in table(n):attempt(n,row,lambda row:cb_angle(row,eq))
def pipe(row,n,std):
 D=f(row[0])
 for pair in row[1].split(' · '):
  try:
   t,m=map(f,pair.split(' — '));assert D>2*t
   add(n,nname(D,t),std,g.annulus(D,t),dict(D=D,t=t),m/.00785,.035)
  except Exception as e:g.skipped.append((n,row[0],pair,str(e)))
for n,fam,std in [('truba-elektrosvarnaya','CHS Welded','GOST 10704-91'),('truba-besshovnaya','CHS Seamless','GOST 8732-2025')]:
 for row in table(n):attempt(fam,row,lambda row:pipe(row,fam,std))
def bars(row,roundbar):
 d,a,m=map(f,row)
 add('Round Bars' if roundbar else 'Square Bars',fmt(d),'GOST 2590-2006' if roundbar else 'GOST 2591-2006',[g.circle(d)] if roundbar else [g.rect(d,d)],dict(D=d) if roundbar else dict(h=d,b=d),a*100,.03)
for n,r in [('krug',True),('kvadrat',False)]:
 for row in table(n):attempt(n,row,lambda row:bars(row,r))
def flat(row):
 b=f(row[0])
 for pair in row[1].split(' · '):
  try:t,m=map(f,pair.split(' — '));add('Flat Bars',nname(b,t),'GOST 103-2006',[g.rect(b,t)],dict(h=b,b=t),m/.00785,.03)
  except Exception as e:g.skipped.append(('Flat Bars',row[0],pair,str(e)))
for row in table('polosa'):attempt('Flat Bars',row,flat)
out=g.order(g.profiles)
(P/'GOST-extra.json').write_text(json.dumps(out,ensure_ascii=False,separators=(',',':')),encoding='utf8')
(P/'gost-extra-skipped.json').write_text(json.dumps(g.skipped,ensure_ascii=False,indent=2),encoding='utf8')
with (P/'gost-extra-validation.csv').open('w',encoding='utf8',newline='') as file:
 w=csv.writer(file);w.writerow(['family','name','area_mm2','ref_area_mm2','difference_percent']);w.writerows(g.report)
for fam,s in out.items():print(fam,len(s['profiles']))
print('TOTAL',sum(len(s['profiles']) for s in out.values()),'families',len(out),'skipped',len(g.skipped))
print('Skipped categories',collections.Counter(x[0] for x in g.skipped))

