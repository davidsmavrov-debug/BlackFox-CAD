# SPDX-License-Identifier: GPL-3.0-only
"""Generate standard sections from measured/nominal dimensions, not model files."""
from pathlib import Path
import ast, csv, html, json, math, re, collections
ROOT=Path(__file__).parent
IN=ROOT/"inputs"
profiles={}
skipped=[]
report=[]
INCH=25.4

def f(x):
    return float(str(x).strip().replace(",","."))
def fmt(n):
    return f"{n:.9g}"
def point(x,y):
    return [round(x,9),round(y,9)]
def poly(points,radii=None):
    """CCW polygon with tangent circular fillets at nominated vertices, in mm."""
    n=len(points); radii=radii or {}
    tokens=[]
    for i,b in enumerate(points):
        radius=float(radii.get(i,0))
        if radius<=1e-8:
            tokens.append(point(*b)); continue
        a,c=points[i-1],points[(i+1)%n]
        l1=math.dist(a,b); l2=math.dist(c,b)
        if min(l1,l2)<1e-8:
            tokens.append(point(*b)); continue
        u=((a[0]-b[0])/l1,(a[1]-b[1])/l1)
        v=((c[0]-b[0])/l2,(c[1]-b[1])/l2)
        theta=math.acos(max(-1,min(1,u[0]*v[0]+u[1]*v[1])))
        if theta<1e-6 or abs(theta-math.pi)<1e-6:
            tokens.append(point(*b));continue
        dist=radius/math.tan(theta/2)
        dist=min(dist,.47*l1,.47*l2)
        radius=dist*math.tan(theta/2)
        q=(b[0]+u[0]*dist,b[1]+u[1]*dist)
        r=(b[0]+v[0]*dist,b[1]+v[1]*dist)
        bi=(u[0]+v[0],u[1]+v[1]); bl=math.hypot(*bi)
        d=radius/math.sin(theta/2)
        center=(b[0]+bi[0]/bl*d,b[1]+bi[1]/bl*d)
        start=math.degrees(math.atan2(q[1]-center[1],q[0]-center[0]))
        turn=(-u[0])*v[1]-(-u[1])*v[0]
        sweep=math.copysign(math.degrees(math.pi-theta),turn)
        tokens.append([round(center[0],9),round(center[1],9),round(radius,9),round(start,9),round(sweep,9)])
        tokens.append(point(*r))
    return ["arcs",tokens]
def rect(w,h,radius=0,cw=False):
    points=[(-w/2,-h/2),(w/2,-h/2),(w/2,h/2),(-w/2,h/2)]
    if cw: points.reverse()
    if not radius:return poly(points)
    return poly(points,{i:radius for i in range(4)})
def circle(d,cw=False):
    return ["arcs",[[0,0,d/2,0,-360 if cw else 360]]]
def ibeam(h,b,tw,tf,r=0,slope=0,toe=0):
    a=b/2; z=h/2; q=tw/2; span=a-q
    slope=min(slope,tf*1.6/span) if span else 0
    tip=tf-slope*span/2; root=tf+slope*span/2
    pts=[(-a,-z),(a,-z),(a,-z+tip),(q,-z+root),(q,z-root),(a,z-tip),(a,z),(-a,z),(-a,z-tip),(-q,z-root),(-q,-z+root),(-a,-z+tip)]
    return [poly(pts,{3:r,4:r,9:r,10:r,2:toe,5:toe,8:toe,11:toe})]
def channel(h,b,tw,tf,r=0,slope=0,toe=0):
    x=-b/2;y=h/2
    span=b-tw;slope=min(slope,tf*1.6/span) if span else 0
    tip=tf-slope*span/2;root=tf+slope*span/2
    pts=[(x,-y),(x+b,-y),(x+b,-y+tip),(x+tw,-y+root),(x+tw,y-root),(x+b,y-tip),(x+b,y),(x,y)]
    return [poly(pts,{3:r,4:r,2:toe,5:toe})]
def tee(h,b,tw,tf,r=0,slope=0):
    a=b/2; q=tw/2;top=h/2; bottom=-h/2
    span=a-q;slope=min(slope,tf*1.6/span) if span else 0
    tip=tf-slope*span/2;root=tf+slope*span/2
    pts=[(-q,bottom),(q,bottom),(q,top-root),(a,top-tip),(a,top),(-a,top),(-a,top-tip),(-q,top-root)]
    return [poly(pts,{2:r,7:r})]
def angle(a,b,t,r=0,toe=0):
    pts=[(0,0),(b,0),(b,t),(t,t),(t,a),(0,a)]
    return [poly(pts,{2:toe,3:r,4:toe})]
def tube(h,b,t,ro,ri):
    assert min(h,b)>2*t
    return [rect(b,h,ro),rect(b-2*t,h-2*t,ri,True)]
def annulus(d,t):
    assert d>2*t>0
    return [circle(d),circle(d-2*t,True)]
def outline_area(ring):
    pts=[]
    for token in ring[1]:
        if len(token)==2:pts.append(token);continue
        x,y,r,start,sweep=token; n=max(1,math.ceil(abs(sweep)/1.0))
        for i in range(n):
            angle=math.radians(start+sweep*i/n);pts.append((x+r*math.cos(angle),y+r*math.sin(angle)))
    return sum(a[0]*b[1]-b[0]*a[1] for a,b in zip(pts,pts[1:]+pts[:1]))/2
def add(family,name,standard,rings,dimensions,source,ref=None,tolerance=.08,note=""):
    a=sum(outline_area(ring) for ring in rings)
    if not math.isfinite(a) or a<=0:
        skipped.append((family,name,"nonpositive area"));return False
    if ref and abs(a-ref)/ref>tolerance:
        skipped.append((family,name,"area difference",round(a/ref-1,4)));return False
    series=profiles.setdefault(family,{"standard":standard,"source":source,"profiles":{}})
    if name in series["profiles"]:
        skipped.append((family,name,"duplicate designation"));return False
    data={"rings":rings,"dimensions":dimensions,"area_mm2":round(a,6)}
    if ref:data["reference_area_mm2"]=round(ref,6)
    if note:data["note"]=note
    series["profiles"][name]=data
    report.append((family,name,round(a,3),round(ref,3) if ref else "",round((a/ref-1)*100,3) if ref else ""))
    return True
def aisc():
    with (IN/"aisc-full.csv").open(encoding="cp1252",newline="") as file:
        reader=csv.reader(file); header=next(reader); idx={n:header.index(n) for n in header}
        rows=[{k:row[i].strip() for k,i in idx.items() if i<84} for row in reader if row and row[0] in ('W','M','S','HP','C','MC','L','WT','MT','ST','HSS','PIPE','2L')]
    assert len(rows)==2299
    # Compare independently extracted subset against the second public CSV.
    with (IN/"aisc-v16.csv").open(encoding="utf-8-sig",newline="") as file:
        check={x["AISC_Manual_Label"].upper():x for x in csv.DictReader(file)}
    assert len(check)==2299
    count=0
    for row in rows:
        kind=row["Type"]; raw=row["AISC_Manual_Label"]; name=raw.replace("/","⁄").upper()
        if kind=="2L":continue # disconnected double angles are not a single closed profile
        if kind=="PIPE":continue # ASME schedule catalog handles these standard tube geometries
        def num(key):
            val=row.get(key,"")
            try:return f(val)*INCH
            except ValueError:return 0
        ref=f(row["A"])*INCH**2
        compare=check.get(raw.upper())
        assert compare and abs(f(compare["A"])*INCH**2-ref)<.001,raw
        note="Nominal section dimensions; no structural capacity is inferred."
        try:
            if kind in ("W","M","S","HP","C","MC","WT","MT","ST"):
                h,b,tw,tf,k=(num(n) for n in ("d","bf","tw","tf","kdes"))
                assert h>2*tf>0 and b>tw>0
                taper=1/6 if kind in ("S","ST","C") else 0
                root=max(0,k-tf-taper*(b-tw)/4)
                dims={"h":h,"b":b,"tw":tw,"tf":tf,"r":root}
                if kind in ("C","MC"):rings=channel(h,b,tw,tf,root,taper)
                elif kind in ("WT","MT","ST"):rings=tee(h,b,tw,tf,root,taper)
                else:rings=ibeam(h,b,tw,tf,root,taper)
                tol=.12 if kind in ("C","MC","S","ST","M","MT") else .05
                if taper:note+=" Taper and toe detail are approximate."
                if kind in ("MC","M","MT"):note+=" Flange slope not provided; parallel-flange approximation."
            elif kind=="L":
                a,b,t,k=(num(n) for n in ("b","d","t","kdes"))
                assert min(a,b)>t>0
                root=max(0,k-t)
                dims={"a":a,"b":b,"t":t,"r":root}
                rings=angle(a,b,t,root);tol=.08
                note+=" Toe radius not specified in dimensional extract."
            elif kind=="HSS":
                t=num("tnom");od=num("OD")
                if od>0:
                    kind="HSS Round";dims={"D":od,"t":t};rings=annulus(od,t)
                else:
                    h,b=num("Ht"),num("B"); assert min(h,b)>2*t
                    kind="HSS Rect";dims={"h":h,"b":b,"t":t,"ro":2*t,"ri":t};rings=tube(h,b,t,2*t,t)
                tol=.16
                note+=" Nominal wall thickness, typical HSS corner radii; AISC reference area uses design thickness."
            else:continue
            if add("USA · AISC 16 "+kind,name,"AISC Shapes Database v16.0 (2023)",rings,dims,"AISC",ref,tol,note):count+=1
        except (ValueError,AssertionError,ZeroDivisionError) as e:
            skipped.append((kind,raw,str(e)))
    print("AISC:",count)
def uk():
    for path in sorted(IN.glob("koyda-*.csv")):
        with path.open(encoding="utf-8-sig",newline="") as stream:
            rows=list(csv.DictReader(stream))
        for row in rows:
            kind=row["section_type"];name=kind+" "+row["designation"]
            standard=row["standard"];ref=f(row["A_cm2"])*100
            try:
                if kind in ("UB","UC","PFC"):
                    h,b,tw,tf,r=(f(row[n]) for n in ("h_mm","b_mm","t_w_mm","t_f_mm","r_mm"))
                    dims={"h":h,"b":b,"tw":tw,"tf":tf,"r":r}
                    rings=(channel if kind=="PFC" else ibeam)(h,b,tw,tf,r)
                elif kind in ("EA","UA"):
                    a,t=f(row["a_mm"]),f(row["t_mm"]);b=f(row.get("b_mm") or a);r,toe=f(row["r_1_mm"]),f(row["r_2_mm"])
                    dims={"a":a,"b":b,"t":t,"r":r,"toe":toe};rings=angle(a,b,t,r,toe)
                elif kind in ("SHS","RHS"):
                    h,t=f(row["h_mm"]),f(row["t_mm"]);b=f(row.get("b_mm") or h)
                    dims={"h":h,"b":b,"t":t,"ro":1.5*t,"ri":t};rings=tube(h,b,t,1.5*t,t)
                elif kind=="CHS":
                    d,t=f(row["d_mm"]),f(row["t_mm"]);dims={"D":d,"t":t};rings=annulus(d,t)
                else:continue
                add("UK · BS "+kind,name,standard,rings,dims,"Koyda",ref,.07)
            except (ValueError,AssertionError,KeyError) as e:skipped.append((kind,name,str(e)))
def pipe():
    tree=ast.parse((IN/"fluids-piping.py").read_text(encoding="utf-8")); variables={}
    for node in tree.body:
        if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name):
            try:variables[node.targets[0].id]=ast.literal_eval(node.value)
            except (ValueError,TypeError):
                if isinstance(node.value,ast.Name) and node.value.id in variables:variables[node.targets[0].id]=variables[node.value.id]
        elif isinstance(node,ast.AnnAssign) and isinstance(node.target,ast.Name) and node.target.id=="schedule_lookup":
            lookup=node.value
    # use only standard wrought and stainless steel schedules
    keep={"5","10","20","30","40","60","80","100","120","140","160","STD","XS","XXS","5S","10S","40S","80S"}
    merged=collections.defaultdict(list)
    for key,val in zip(lookup.keys,lookup.values):
        sch=ast.literal_eval(key)
        if sch not in keep:continue
        nps,ids,od,t=[variables[x.id] for x in val.elts]
        assert len(nps)==len(ids)==len(od)==len(t)
        for n,i,d,w in zip(nps,ids,od,t):
            assert d>2*w>0 and abs(d-2*w-i)<.7
            group="Stainless" if sch.endswith("S") else "Steel"
            merged[(group,n,d,w)].append(sch)
    for (group,n,d,t),schs in merged.items():
        name="NPS "+fmt(n)+" · "+", ".join(schs)
        standard="ASME B36.19M-2004" if group=="Stainless" else "ASME B36.10M-2004"
        add("USA · ASME Pipe "+group,name,standard,annulus(d,t),{"D":d,"t":t},"fluids")
def timber():
    board_t=[(0.375,5/16,11/32),(.5,7/16,15/32),(.625,9/16,19/32),(.75,5/8,11/16),(1,.75,25/32),(1.25,1,1+1/32),(1.5,1.25,1+9/32)]
    wnom=[2,3,4,5,6,7,8,9,10,11,12,14,16]
    dryw=[1.5,2.5,3.5,4.5,5.5,6.5,7.25,8.25,9.25,10.25,11.25,13.25,15.25]
    greenw=[1+9/16,2+9/16,3+9/16,4+5/8,5+5/8,6+5/8,7.5,8.5,9.5,10.5,11.5,13.5,15.5]
    dim_t=[(2,1.5,1+9/16),(2.5,2,2+1/16),(3,2.5,2+9/16),(3.5,3,3+1/16),(4,3.5,3+9/16),(4.5,4,4+1/16)]
    dwn=[2,2.5,3,3.5,4,4.5,5,6,8,10,12,14,16]
    dwd=[1.5,2,2.5,3,3.5,4,4.5,5.5,7.25,9.25,11.25,13.25,15.25]
    dwg=[1+9/16,2+1/16,2+9/16,3+1/16,3+9/16,4+1/16,4+5/8,5+5/8,7.5,9.5,11.5,13.5,15.5]
    for condition,index in (("Dry",1),("Green",2)):
        for cat,thicks,widths,wactual in (("Boards",board_t,wnom,dryw if index==1 else greenw),("Dimension",dim_t,dwn,dwd if index==1 else dwg)):
            for tr in thicks:
                for wn,w in zip(widths,wactual):
                    if wn<tr[0]:continue
                    a,b=tr[index]*INCH,w*INCH
                    add("USA · PS20 "+cat+" "+condition,fmt(tr[0])+"x"+fmt(wn),"DOC PS 20-25, Table 3", [rect(a,b)],{"b":a,"h":b},"NIST",note="Minimum dressed size, nominal inch designation; geometry is actual size.")
        for tn in range(5,17):
            for wn in range(tn,17):
                def dressed(n):return n-(.5 if index==2 or n<=6 else .75 if n<16 else 1)
                a,b=dressed(tn)*INCH,dressed(wn)*INCH
                add("USA · PS20 Timbers "+condition,f"{tn}x{wn}","DOC PS 20-25, Table 3",[rect(a,b)],{"b":a,"h":b},"NIST",note="Minimum dressed size.")
    # Swedish public handbook established stock dimensions. Rectangular sections only.
    groups={"GL28c":{42:[180,225,270],56:[225,270],66:[270,315]},
            "GL30c":{90:[180,225,270,315,360,405,450],115:[180,225,270,315,360,405,450,495,630],140:[225,270,315,360,405]},
            "GL30h":{90:[90],115:[115],140:[135,140],160:[160],165:[165]}}
    for grade,table in groups.items():
        for b,hs in table.items():
            for h in hs:add("Nordic · Glulam "+grade,f"{b}x{h}","Swedish Wood Glulam Handbook v2 (2024), Table 1.5 / EN 14080",[rect(b,h)],{"b":b,"h":h},"Swedish Wood",note="Stock nominal dimensions; strength grade label only.")
def jis():
    tree=ast.parse((IN/"jis-quetzal.py").read_text(encoding="utf-8-sig")); data={}
    for n in tree.body:
        if isinstance(n,ast.Assign) and isinstance(n.targets[0],ast.Name):
            try:data[n.targets[0].id]=ast.literal_eval(n.value)
            except (ValueError,TypeError):pass
    for key,fam in (("H_ss_w","H"),("H_ss_m","H"),("H_ss_t","H"),("angle_ss_equal","L"),("angle_ss_unequal","L"),("I_ss","I"),("channel_ss","C"),("CT_ss","T")):
        for name,row in data[key].items():
            try:
                if fam=="H":
                    h,b,tw,tf,r,area=row[:6];rings=ibeam(h,b,tw,tf,r);dims={"h":h,"b":b,"tw":tw,"tf":tf,"r":r}
                elif fam=="L":
                    a,b,t,r,toe,area=row[:6];rings=angle(a,b,t,r,toe);dims={"a":a,"b":b,"t":t,"r":r,"toe":toe}
                elif fam in ("I","C"):
                    h,b,tw,tf,r,toe,area=row[:7];rings=(ibeam if fam=="I" else channel)(h,b,tw,tf,r,1/6,toe);dims={"h":h,"b":b,"tw":tw,"tf":tf,"r":r}
                else:
                    h,b,tw,tf,r,area=row[:6];rings=tee(h,b,tw,tf,r);dims={"h":h,"b":b,"tw":tw,"tf":tf,"r":r}
                add("Japan · JIS "+fam,fam+" "+name.replace("/","⁄"),"JIS G 3192 (standard nominal section dimensions)",rings,dims,"quetzal",area*100,.10 if fam in ("I","C") else .06)
            except (ValueError,ZeroDivisionError,TypeError,AssertionError) as e:skipped.append((fam,name,str(e)))
def gost():
    s=(IN/"gost-h.html").read_text(encoding="utf-8",errors="replace")
    found=0
    for row in re.findall(r"<tr[^>]*>(.*?)</tr>",s,re.S|re.I):
        cells=[html.unescape(re.sub(r"<[^>]+>","",x)).strip() for x in re.findall(r"<td[^>]*>(.*?)</td>",row,re.S|re.I)]
        if len(cells)!=18 or not re.fullmatch(r"\d+[А-Яа-яЁё]+\d+",cells[0]):continue
        name=cells[0]
        try:
            h,b,tw,tf=f(cells[1]),f(cells[2]),f(cells[3]),f(cells[4]);r=f(cells[7]);area=f(cells[8])*100
            if add("GOST · Parallel I/H",name,"GOST R 57837-2017",ibeam(h,b,tw,tf,r),{"h":h,"b":b,"tw":tw,"tf":tf,"r":r},"GOST",area,.035):found+=1
        except (ValueError,ZeroDivisionError) as e:skipped.append(("GOST",name,str(e)))
    print("GOST validated",found)

# Additional European dimensional series, independent outline generation.
def europe_extra():
    # Swedish Wood cross-sectional dimension matrices, commonly stocked sizes.
    sawn={12:[100,125],16:[75,100,125,150],19:[25,38,50,75,100,125,150],22:[38,50,75,100,125,150,175,200],25:[25,38,50,75,100,125,150,175,200],32:[75,100,125,150,175,200],38:[38,50,75,100,125,150,175,200,225,250],44:[75,100,125,150,175,200,225,250],47:[75,100,125,150,175,200,225,250],50:[50,75,100,125,150,175,200,225,250],63:[75,100,125,150,175,200,225,250],75:[75,100,125,150,175,200,225,250],100:[100,150,175,200,225,250]}
    planed={9:[70,95],12:[70,95,120,145],13:[70,95,120,145],15:[21,22,33,34,45,70,95,120,145],16:[21,22,33,34,45,70,95,120,145],18:[70,95,120,145,170],19:[70,95,120,145,170],21:[21,22,33,34,45,70,95,120,145,170,195,220],22:[22,33,34,45,70,95,120,145,170,195,220],28:[45,70,95,120,145,170],33:[33,34,45,70,95,120,145,170,195],34:[34,45,70,95,120,145,170,195],45:[45,70,95,120,145,170,195,220],70:[70,95,120,145,170,195,220]}
    for kind,matrix,std in [('Sawn',sawn,'SS-EN 1313-1 / EN 336'),('Planed',planed,'SS-EN 336 tolerance class 2')]:
        for t,ws in matrix.items():
            for w in ws:
                add('Nordic · Timber '+kind,f'{t}x{w}',std,[rect(t,w)],{'b':t,'h':w},'Swedish Wood',note='Common stocked cross-section in Sweden, dimensions at 20% moisture; standard controls tolerance, not all stock combinations.')
    # EN 10055 equal-flange tee nominal dimensions. R at root, R1 flange toes, R2 web toes.
    for h,t,r1,r2,area in [(30,4,2,1,2.26),(35,4.5,2.5,1,2.97),(40,5,2.5,1,3.77),(50,6,3,1.5,5.66),(60,7,3.5,2,7.94),(70,8,4,2,10.6),(80,9,4.5,2,13.6),(100,11,5.5,3,20.9),(120,13,6.5,3,29.6),(140,15,7.5,4,39.9)]:
        a=h/2;q=t/2;top=h/2;bottom=-top
        pts=[(-q,bottom),(q,bottom),(q,top-t),(a,top-t),(a,top),(-a,top),(-a,top-t),(-q,top-t)]
        rings=[poly(pts,{0:r2,1:r2,2:t,3:r1,6:r1,7:t})]
        add('Europe · T Equal Flange',f'T {h}','EN 10055:1995',rings,{'h':h,'b':h,'tw':t,'tf':t,'r':t,'toe_flange':r1,'toe_web':r2},'EN 10055',area*100,.03)
    ubp=[('203x203x45',200.2,205.9,9.5,9.5,10.2,57.2),('203x203x54',204,207.7,11.3,11.4,10.2,68.7),('254x254x63',247.1,256.6,10.6,10.7,20,82.3),('254x254x71',249.7,258,12,12,20,92.4),('254x254x85',254.3,260.4,14.4,14.3,20,110),('305x305x79',299.3,306.4,11,11.1,20,102),('305x305x88',301.7,307.8,12.4,12.3,20,114),('305x305x95',303.7,308.7,13.3,13.3,20,122),('305x305x110',307.9,310.7,15.3,15.4,20,142),('305x305x126',312.3,312.9,17.5,17.6,20,162),('305x305x149',318.5,316,20.6,20.7,20,190),('305x305x186',328.3,320.9,25.5,25.6,2,235),('305x305x223',337.9,325.7,30.3,30.4,20,285),('356x368x109',346.4,371,12.8,12.9,20,140),('356x368x133',352,373.8,15.6,15.7,20,172),('356x368x152',356.4,376,17.8,17.9,20,195),('356x368x174',361.4,378.5,20.3,20.4,20,223)]
    for name,h,b,tw,tf,r,area in ubp:
        add('UK · BS UBP','UBP '+name,'BS EN 10365:2017',ibeam(h,b,tw,tf,r),{'h':h,'b':b,'tw':tw,'tf':tf,'r':r},'British Steel',area*100,.03)

def aluminium():
    # Nominal dimensional facts from Aluminum Standards and Data (2006),
    # standard association C and I shapes, reproduced in Kaiser public datasheet.
    channels=[
      (2,1,.13,.13,.10,.491),(2,1.25,.17,.26,.15,.911),(3,1.5,.13,.20,.25,.965),(3,1.75,.17,.26,.25,1.358),
      (4,2,.15,.23,.25,1.478),(4,2.25,.19,.29,.25,1.982),(5,2.25,.15,.26,.30,1.881),(5,2.75,.19,.32,.30,2.627),
      (6,2.5,.17,.29,.30,2.410),(6,3.25,.21,.35,.30,3.427),(7,2.75,.17,.29,.30,2.725),(7,3.5,.21,.38,.30,4.009),
      (8,3,.19,.35,.30,3.526),(8,3.75,.25,.41,.35,4.923),(9,3.25,.23,.35,.35,4.237),(9,4,.29,.44,.35,5.927),
      (10,3.5,.25,.41,.35,5.218),(10,4.25,.31,.50,.40,7.109),(12,4,.29,.47,.40,7.036),(12,5,.35,.62,.45,10.053)]
    beams=[(3,2.5,.13,.20,.25,1.392),(3,2.5,.15,.26,.25,1.726),(4,3,.15,.23,.25,1.965),(4,3,.17,.29,.25,2.375),
      (5,3.5,.19,.32,.30,3.146),(6,4,.19,.29,.30,3.427),(6,4,.21,.35,.30,3.990),(7,4.5,.23,.38,.30,4.932),
      (8,5,.23,.35,.30,5.256),(8,5,.25,.41,.30,5.972),(9,5.5,.27,.44,.30,7.110),(10,6,.25,.41,.40,7.352),
      (10,6,.29,.50,.40,8.747),(12,7,.29,.47,.40,9.925),(12,7,.31,.62,.40,12.153)]
    for kind,table,fn in [('Channel',channels,channel),('I-Beam',beams,ibeam)]:
        for h,b,tw,tf,r,a in table:
            name=f'{fmt(h)}x{fmt(b)}x{fmt(tw)}x{fmt(tf)}'
            dims=dict(zip(['h','b','tw','tf','r'],[x*INCH for x in (h,b,tw,tf,r)]))
            add('USA · Aluminium AA '+kind,name,'Aluminum Association standard structural shapes (2006)',fn(**dims),dims,'Kaiser / AA',a*INCH**2,.035,note='Inch designation; aluminum extrusion, set material density separately.')

def order(profiles):
    def dimensions_key(item):
        name,row=item; dims=row["dimensions"]
        if "D" in dims:k=[dims["D"],dims.get("t",0)]
        elif "a" in dims:k=[max(dims["a"],dims["b"]),min(dims["a"],dims["b"]),dims["t"]]
        else:k=[max(dims.get("h",0),dims.get("b",0)),min(dims.get("h",0),dims.get("b",0)),dims.get("t",dims.get("tw",0))]
        return (*k,row["area_mm2"],name)
    return {fam:dict(series,profiles=dict(sorted(series["profiles"].items(),key=dimensions_key)))
             for fam,series in sorted(profiles.items()) if series["profiles"]}
if __name__=="__main__":
    aisc();uk();pipe();timber();jis();gost();europe_extra();aluminium()
    ordered=order(profiles)
    (ROOT/"Standardized.json").write_text(json.dumps(ordered,ensure_ascii=False,separators=(",",":"))+"\n",encoding="utf-8")
    (ROOT/"skipped.json").write_text(json.dumps(skipped,ensure_ascii=False,indent=2),encoding="utf-8")
    with (ROOT/"geometry-validation.csv").open("w",encoding="utf-8",newline="") as file:
        writer=csv.writer(file);writer.writerow(["family","profile","geometry_area_mm2","reference_area_mm2","difference_percent"]);writer.writerows(report)
    for name,series in ordered.items():print(name,len(series["profiles"]))
    print("TOTAL",len(ordered),sum(len(s["profiles"]) for s in ordered.values()),"skipped",len(skipped))


