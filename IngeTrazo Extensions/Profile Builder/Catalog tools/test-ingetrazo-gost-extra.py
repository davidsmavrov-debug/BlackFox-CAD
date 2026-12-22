import os,pathlib,json,math
from PySide6.QtGui import QVector3D
from blackfox_profile_builder.geometry import expand_ring,build_member,section_area
from core.solids import solid_report
p=pathlib.Path(os.environ["BF_EXPANSION"])
s=json.loads((p/"GOST-extra.json").read_text(encoding="utf-8"))

failed=[];passed=0
for fam,series in s.items():

 for name,row in series["profiles"].items():
  try:
   rings=[expand_ring(x) for x in row["rings"]]
   a=section_area(rings)
   assert a>0
   group=build_member(name,rings,[QVector3D(0,0,0),QVector3D(1,0,0)],False)
   assert all(len(e.faces)==2 for e in group.mesh.edges)
   _,volume=solid_report(group.mesh)
   factor=group.ext["blackfox_profile_builder"]["mesh_factor"]
   assert volume is not None and abs(volume/factor**3-a)/a<.015, (volume,a,factor)
   passed+=1
  except Exception as e:failed.append([fam,name,str(e)])
 print(fam,len(series["profiles"]),"done",len(failed),"failures",flush=True)
(p/"ingetrazo-gost-extra-failed.json").write_text(json.dumps(failed,ensure_ascii=False,indent=2),encoding="utf-8")
print("IngeTrazo native sweeps",passed,"passed",len(failed),"failed")



