from pathlib import Path
import subprocess
p=Path(__file__).resolve().parent
t=p/'narrated-temp';t.mkdir(exist_ok=True)
def ff(*args):
 subprocess.run(['ffmpeg','-hide_banner','-loglevel','error','-y',*map(str,args)],check=True)
subprocess.run(['pdftoppm','-scale-to','1280','-png',str(p/'dark-factory.pdf'),str(t/'slide')],check=True)
parts=[]
def slide(n,d):
 src=t/f'slide-{n}.png'; out=t/f'part-{len(parts)}.mp4'
 ff('-loop','1','-i',src,'-t',d,'-vf','scale=1280:720,setsar=1,fps=30','-c:v','libx264','-preset','ultrafast','-pix_fmt','yuv420p',out);parts.append(out)
slide(1,8);slide(2,13);slide(3,12)
out=t/f'part-{len(parts)}.mp4'
ff('-ss','45','-i',p/'band-codex-handoff-02.mp4','-t','28','-vf','crop=1020:590:15:40,scale=1280:720,setsar=1,fps=30','-an','-c:v','libx264','-preset','ultrafast','-pix_fmt','yuv420p',out);parts.append(out)
out=t/f'part-{len(parts)}.mp4'
ff('-loop','1','-i',p/'live-api-transcript.png','-t','18','-vf','scale=1280:720,setsar=1,fps=30','-c:v','libx264','-preset','ultrafast','-pix_fmt','yuv420p',out);parts.append(out)
slide(7,10);slide(8,10)
lst=t/'list.txt';lst.write_text(''.join("file '"+str(x).replace('\\','/')+"'\n" for x in parts),encoding='utf-8')
ff('-f','concat','-safe','0','-i',lst,'-i',p/'narration-india.mp3','-map','0:v','-map','1:a','-c:v','copy','-af','apad','-c:a','aac','-movflags','+faststart','-shortest',p/'narrated-preview.mp4')
print(p/'narrated-preview.mp4')
