from html.parser import HTMLParser
from pathlib import Path
import re
class P(HTMLParser):
 def __init__(self):
  super().__init__(convert_charrefs=True);self.tables=[];self.tab=None;self.row=None;self.cell=None;self.depth=0
 def handle_starttag(self,tag,attrs):
  if tag=='table':
   self.depth+=1
   if self.depth==1:self.tab=[]
  if self.depth==1 and tag=='tr':self.row=[]
  if self.depth==1 and tag in ('td','th') and self.row is not None:self.cell=['',dict(attrs)]
 def handle_endtag(self,tag):
  if tag in ('td','th') and self.cell is not None:
   self.row.append((' '.join(self.cell[0].split()),self.cell[1]));self.cell=None
  if tag=='tr' and self.row is not None and self.depth==1:self.tab.append(self.row);self.row=None
  if tag=='table':
   if self.depth==1:self.tables.append(self.tab);self.tab=None
   self.depth-=1
 def handle_data(self,d):
  if self.cell is not None:self.cell[0]+=d
def read(f):
 raw=f.read_bytes()
 enc='cp1251' if re.search(br'charset\s*=\s*["\']?windows-1251',raw[:3000],re.I) else 'utf8'
 p=P();p.feed(raw.decode(enc,errors='replace'));return p.tables
if __name__=='__main__':
 for f in sorted((Path(__file__).parent/'gost-extra-inputs').glob('*.html')):
  t=read(f);print('\n',f.name,'tables',len(t))
  for i,tab in enumerate(t):
   if len(tab)<4:continue
   print(i,'rows',len(tab),'cols',[len(r) for r in tab[:8]])
   for r in tab[:4]:print([x[0] for x in r][:20])
