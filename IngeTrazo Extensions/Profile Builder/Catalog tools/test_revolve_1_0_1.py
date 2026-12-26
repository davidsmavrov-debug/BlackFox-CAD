# SPDX-License-Identifier: GPL-3.0-only
"""Regression against native IngeTrazo 0.6.6; run with package and host on PYTHONPATH."""
import math
import pathlib
import tempfile
import json
from unittest.mock import patch
from PySide6.QtWidgets import QApplication,QWidget
from PySide6.QtGui import QVector3D as V
from core.scene import Scene
from core.history import History
from core.solids import solid_report
from core.orient import signed_volume
from formats.igz import save_scene,load_into
from blackfox_profile_builder import geometry as g
from blackfox_profile_builder.interface import Workspace
from blackfox_profile_builder.catalog import Catalog
from blackfox_profile_builder.version import __version__

app=QApplication.instance() or QApplication([])
package=pathlib.Path(g.__file__).parent
catalog=json.loads((package/'European.json').read_text(encoding='utf-8'))

def rings_of(family,name):
    row=catalog[family]['profiles'][name]
    return [g.expand_ring(x) for x in (row['rings'] if isinstance(row,dict) else row)]

def predicted_volume(rings, clearance, sweep, sides):
    left,_,_,_=g.ring_bounds(rings)
    integral=0
    for ring in g.oriented_rings(rings):
        for (x,y),(u,v) in zip(ring,ring[1:]+ring[:1]):
            x=x-left+clearance
            u=u-left+clearance
            integral+=(x+u)*(x*v-u*y)/6
    return integral*sides*math.sin(math.radians(abs(sweep)/sides))

def verify(group,rings,gap,sides,sweep,start=V(),end=V(0,0,1)):
    assert all(len(e.faces)==2 and e.faces[0] is not e.faces[1] for e in group.mesh.edges)
    assert g._revolve_manifold(group.mesh)
    ok,vol=solid_report(group.mesh)
    assert ok and vol > 0
    expected=predicted_volume(rings,gap,sweep,sides)
    assert abs(vol-expected)/expected < .02, (vol,expected,group.name)
    assert signed_volume(group.mesh)>0
    axis=(end-start).normalized()
    dist=[]
    for vertex in group.mesh.vertices:
        p=vertex.position-start
        dist.append((p-axis*V.dotProduct(axis,p)).length())
    assert abs(min(dist)-gap) < 1e-5, (min(dist),gap)
    return vol

cases=[('CHS-CF','CHS 21.3x1.5'),('RHS-CF','RHS 20x10x2'),('SHS-CF','SHS 15x15x2')]
count=0
for family,name in cases:
    rings=rings_of(family,name)
    for sweep in (90,-90,360,-360):
        gap=g.suggested_revolve_clearance(rings,48,sweep)
        assert gap>0
        group=g.revolve_section(name,rings,V(),V(0,0,1),48,sweep,False,gap)
        verify(group,rings,gap,48,sweep)
        count+=1
        print(name,sweep,'passed',flush=True)
    # Model input allows 0 explicitly; valid old placements are preserved, and
    # collapsed cases report an actionable error, never a hidden dimension change.
    try:
        fallback=g.revolve_section(name,rings,V(),V(0,0,1),48,90,False,0)
    except ValueError as exc:
        assert 'Axis clearance' in str(exc)
    else:
        verify(fallback,rings,0,48,90)

# All six warm/cold rolled hollow families, three sizes per family.
for family in ('CHS-CF','CHS-HF','RHS-CF','RHS-HF','SHS-CF','SHS-HF'):
    keys=list(catalog[family]['profiles'])
    for name in (keys[0],keys[len(keys)//2],keys[-1]):
        if (family,name) in cases: continue
        rings=rings_of(family,name)
        gap=g.suggested_revolve_clearance(rings,48,90)
        group=g.revolve_section(name,rings,V(),V(0,0,1),48,90,False,gap)
        verify(group,rings,gap,48,90)
        count+=1
        print(name,90,'passed',flush=True)

# Exact custom clearance and arbitrary axis, preserving translation / rotation.
rings=rings_of(*cases[0])
start,end=V(.25,-.5,.75),V(.7,.1,1.3)
group=g.revolve_section('custom axis',rings,start,end,16,-90,False,.0255)
verify(group,rings,.0255,16,-90,start,end)
count+=1
# Legacy rectangular section at zero gap stays unchanged, with a solid axis.
rect=[[(0,0),(.03,0),(.03,.05),(0,.05)]]
assert g.suggested_revolve_clearance(rect,48,90)==0
for sweep in (90,-90,360,-360):
    group=g.revolve_section('legacy rectangle',rect,V(),V(0,0,1),48,sweep,False)
    verify(group,rect,0,48,sweep)
    count+=1
for invalid in (-.001,float('nan'),float('inf')):
    try: g.revolve_section('invalid',rect,V(),V(0,0,1),48,90,False,invalid)
    except ValueError as exc: assert 'nonnegative' in str(exc)
    else: raise AssertionError('Accepted invalid radial gap')
# An open section is still an uncapped sheet, not required to be a solid.
sheet=g.revolve_section('open',[[(0,0),(.03,.05)]],V(),V(0,0,1),12,90,True,.02)
assert sheet.mesh.faces and not solid_report(sheet.mesh)[0]

class View(QWidget):
    def __init__(self):
        super().__init__()
        self.scene=Scene()
        self.history=History(self.scene)
    def notify_scene_changed(self): pass

with tempfile.TemporaryDirectory() as d:
    d=pathlib.Path(d)
    viewport=View()
    ui=Workspace(viewport,Catalog(d/'prefs'))
    ui.error=lambda error: (_ for _ in ()).throw(error)
    ui.active_profile=lambda: ('UI CHS',rings,False)
    edge=viewport.scene.mesh.add_edge(V(),V(0,0,1))
    viewport.scene.selection={edge}
    with patch('blackfox_profile_builder.interface.QInputDialog.getInt',return_value=(24,True)), patch('blackfox_profile_builder.interface.QInputDialog.getDouble',side_effect=[(90,True),(25.5,True)]) as dialog:
        ui.revolve()
        assert 'nearest boundary' in dialog.call_args_list[-1].args[2]
    verify(viewport.scene.groups[-1],rings,.0255,24,90)
    assert viewport.history.undo() and not viewport.scene.groups
    with patch('blackfox_profile_builder.interface.QInputDialog.getInt',return_value=(24,True)), patch('blackfox_profile_builder.interface.QInputDialog.getDouble',side_effect=[(-90,True),(30,True)]), patch.object(ui,'pick_model_points',side_effect=lambda n,make: make([V(),V(0,0,1)],False)):
        ui.revolve(True)
    verify(viewport.scene.groups[-1],rings,.03,24,-90)
    # Save and reopen the resulting IGZ, verifying native volume and clearance.
    out=d/'revolved.igz'
    save_scene(viewport.scene,out)
    scene=Scene()
    load_into(scene,out)
    verify(scene.groups[-1],rings,.03,24,-90)
    count+=2
    # Dialog cancellation must leave model unchanged.
    before=len(viewport.scene.groups)
    with patch('blackfox_profile_builder.interface.QInputDialog.getInt',return_value=(24,True)), patch('blackfox_profile_builder.interface.QInputDialog.getDouble',side_effect=[(90,True),(10,False)]):
        ui.revolve()
    assert len(viewport.scene.groups)==before
print('ALL PASSED',count,'solid clearance, volume and topology cases; undo, axis selection, pick, save/reopen, cancel, open and invalid-input checks;',__version__,flush=True)
