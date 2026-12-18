"""Encode the README tour from existing synthetic fixture screenshots.

Requirements: Python 3, Pillow, and DejaVu Sans. No service is started.
"""
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
P=ROOT.parent
def slideshow(n,name,shots,title,palette):
 from PIL import Image,ImageDraw,ImageFont
 d=P/n/'.github/assets';d.mkdir(parents=True,exist_ok=True)
 font='/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf';bold='/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf'
 frames=[]
 for i,(path,caption) in enumerate(shots,1):
  orig=Image.open(P/n/path).convert('RGB');orig.thumbnail((1160,625))
  frame=Image.new('RGB',(1200,768),palette[0]); frame.paste(orig,((1200-orig.width)//2,65+(626-orig.height)//2))
  p=ImageDraw.Draw(frame); p.text((25,15),title,font=ImageFont.truetype(bold,28),fill=palette[1])
  p.text((25,715),f'{i} / {len(shots)}  ·  {caption}',font=ImageFont.truetype(font,24),fill=palette[1])
  frames.append(frame)
 frame=frames[0]
 frame.save(d/f'{name}-still.webp',quality=84,method=6)
 for q in (73,63,52,40):
  fp=d/f'{name}.webp';frame.save(fp,save_all=True,append_images=frames[1:],duration=3600,loop=0,quality=q,method=6)
  if fp.stat().st_size<1000000:break
 assert fp.stat().st_size<1000000

slideshow(ROOT.name, "demo-tour", [('assets/readme/screenshots/overview.png', 'Inspect admin overview'), ('assets/readme/screenshots/live-feed.png', 'Review a forward-auth decision'), ('assets/readme/screenshots/public-access.png', 'Review public-access rules'), ('assets/readme/screenshots/users.png', 'Inspect users and sessions')], 'RAuth  /  demo screenshots', ('#1b161d', '#f7edef'))
