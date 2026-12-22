from reportlab.pdfgen import canvas
from reportlab.lib.colors import HexColor
from pathlib import Path
import json
p=Path(__file__).parent
c=canvas.Canvas(str(p/'dark-factory.pdf'),pagesize=(960,540))
c.setTitle('Dark Factory | Exposure')
bg='#101B2B'; ink='#EDF4FA'; muted='#A9BBD0'; accent='#4DE0C1'
def txt(x,y,s,size=16,color=ink,font='Helvetica'):
 c.setFillColor(HexColor(color));c.setFont(font,size);c.drawString(x,y,s)
def box(x,y,w,h,color='#1B2C40'):
 c.setFillColor(HexColor(color));c.roundRect(x,y,w,h,12,fill=1,stroke=0)
def base(n,title,kicker):
 c.setFillColor(HexColor(bg));c.rect(0,0,960,540,fill=1,stroke=0)
 txt(48,499,'DARK FACTORY  /  STARFIELD x BAND',12,accent,'Helvetica-Bold')
 txt(48,442,title,32,ink,'Helvetica-Bold')
 txt(48,409,kicker,15,muted)
 txt(48,22,'EXPOSURE  /  HACKATHON 2026',10,muted)
 txt(875,22,f'{n:02d} / 08',10,muted)
def end(): c.showPage()
base(1,'Dark Factory','An autonomous software factory for fleet exposure management')
box(48,95,864,260)
txt(76,275,'Exposure',42,ink,'Helvetica-Bold')
txt(76,231,'Track fleet software, published advisories and daily patch decisions.',19,muted)
txt(76,161,'Built through coordinated coding-agent handoffs in BAND.',17,accent)
end()
base(2,'The operational problem','Fleet teams have limited maintenance slots and changing exposure.')
for x,num,title,lines in [(48,'01','Observe',['Track releases and advisories','Record scanner observations']),(340,'02','Assess',['Identify affected deployments','Determine fix-by deadlines']),(632,'03','Plan',['Allocate maintenance slots','Return a daily patch plan'])]:
 box(x,125,280,230);txt(x+20,315,num,16,accent);txt(x+20,270,title,24,ink,'Helvetica-Bold')
 for i,l in enumerate(lines):txt(x+20,222-i*27,l,14,muted)
end()
base(3,'Five seats share ownership','Runtime probes: Codex Astra low and Claude Code Opus; session verification pending.')
roles=[('Coordinator','Plans work and delegates'),('Builder','Implements and commits'),('Tester','Checks public behavior'),('Optimizer','Measures policy and latency'),('Reviewer','Approves or rejects')]
for i,(role,desc) in enumerate(roles):
 y=350-i*53;box(48,y-28,864,45);txt(68,y-10,role,17,accent,'Helvetica-Bold');txt(300,y-10,desc,16,ink);txt(650,y-10,('Claude Code / Opus probe' if role in ('Builder','Tester') else 'Codex / Astra low'),14,muted)
end()
base(4,'Four planned stages','The specification builds cumulatively; completion is reported on slide 7.')
for i,(title,desc) in enumerate([('Fleet and plans','Deployments, scans, advisories and daily plans'),('Dashboard','Four ecosystems and shared upgrade slots'),('Dependencies','Top-level attribution and historical exposure reads'),('Lifecycle','Amendments, withdrawals, accepted risk and failed upgrades')]):
 x=48+(i%2)*440;y=230-(i//2)*126
 box(x,y,424,108);txt(x+18,y+75,f'STAGE {i+1}',12,accent);txt(x+18,y+48,title,20,ink,'Helvetica-Bold');txt(x+18,y+20,desc,13,muted)
end()
base(5,'BAND assignments in the room','Actual addressed assignments from the current factory run.')
box(48,80,555,300)
c.drawImage(str(p/'band-evidence.png'),62,92,width=527,height=275,preserveAspectRatio=True,anchor='c')
txt(625,335,'What to look for',20,accent,'Helvetica-Bold')
for i,line in enumerate(['Coordinator assigns roles','@mentions identify owners','Work items carry task briefs','Review follows the revision']):
 txt(625,285-i*36,line,15,ink)
end()
base(6,'A prior run exposed a defect','Prior judged attempt: Stage 1 transfer integrity review.')
box(48,105,864,250)
txt(72,305,'01  /  Reject',17,accent,'Helvetica-Bold');txt(280,305,'Reviewer rejected the transfer integrity behavior.',16)
txt(72,248,'02  /  Repair',17,accent,'Helvetica-Bold');txt(280,248,'The factory attempted repairs over three rounds.',16)
txt(72,191,'03  /  Retry',17,accent,'Helvetica-Bold');txt(280,191,'The unresolved gate led to a fresh attempt.',16)
txt(72,135,'Prior attempt shown for process evidence; final results follow.',15,muted)
end()
base(7,'Judged run evidence','Final results, elapsed time and spend require verified evidence.')
data=json.loads((p/'results.json').read_text()) if (p/'results.json').exists() else {}
box(48,105,864,250)
for i,line in enumerate(data.get('lines',['Final completed stages: pending verification','Clean-build and cumulative checks: pending','Elapsed time and model spend: pending measurement','Public repository URL: pending'])):
 txt(72,305-i*34,line,18,ink)
end()
base(8,'Architecture and handover','Service boundaries and the evidence needed to reproduce the run.')
for x,title,lines in [(48,'Inputs',['Release and advisory feed','Scanner observations']),(340,'Service',['Persist fleet state','Calculate exposure','Choose daily upgrades']),(632,'Outputs',['API responses','Operations dashboard','Daily patch plan'])]:
 box(x,158,280,190)
 txt(x+18,309,title,21,accent,'Helvetica-Bold')
 for j,line in enumerate(lines): txt(x+18,271-j*27,line,15,ink)
box(48,62,864,70)
txt(66,103,'Handover',16,accent,'Helvetica-Bold')
txt(205,103,'Dockerfile + RUN.md + source, full room export, mandates and usage',15,ink)
txt(205,79,'Run the isolated harness and follow RUN.md from a clean clone.',14,muted)
end()
c.save()
