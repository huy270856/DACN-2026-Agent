# Read-only availability probe. Prints COUNTS only: no names, paths, URLs.
import os, time, winreg, ctypes
from pathlib import Path
print("is_admin", bool(ctypes.windll.shell32.IsUserAnAdmin()))
d = Path.home()/"Downloads"
n=motw=host=pe=wk=rec=0; now=time.time(); t0=time.perf_counter()
for r,ds,fs in os.walk(d):
    if len(Path(r).relative_to(d).parts)>=2: ds[:]=[]
    for f in fs:
        p=os.path.join(r,f)
        try: st=os.stat(p)
        except OSError: continue
        n+=1; pe+=f.lower().endswith((".exe",".dll",".msi",".scr")); wk+=now-st.st_ctime<7*86400
        try:
            z=open(p+":Zone.Identifier","rb").read(4096); motw+=1; host+=b"HostUrl=" in z
        except OSError: pass
print("downloads(depth<=2): files",n,"exe-like",pe,"created<7d",wk,"with MOTW",motw,"with HostUrl",host,"scan_s",round(time.perf_counter()-t0,2))
def cnt(h,k):
    try:
        with winreg.OpenKey(h,k) as x: i=winreg.QueryInfoKey(x); return f"readable subkeys={i[0]} values={i[1]}"
    except OSError as e: return f"NOT READABLE ({e.winerror})"
CU,LM=winreg.HKEY_CURRENT_USER,winreg.HKEY_LOCAL_MACHINE
U=r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\Count"
print("UserAssist(run count+last run, GUI via Explorer):",cnt(CU,U))
print("Run HKCU:",cnt(CU,r"Software\Microsoft\Windows\CurrentVersion\Run")); print("Run HKLM:",cnt(LM,r"Software\Microsoft\Windows\CurrentVersion\Run"))
print("BAM:",cnt(LM,r"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings"))
try: print("Prefetch entries",len(os.listdir(r"C:\Windows\Prefetch")))
except OSError as e: print("Prefetch NOT READABLE",e.winerror)
su=Path(os.environ["APPDATA"])/r"Microsoft\Windows\Start Menu\Programs\Startup"; print("Startup folder readable",su.is_dir())
import psutil; t0=time.perf_counter(); a=b=0
for p in psutil.process_iter(["exe"]): a+=1; b+=bool(p.info["exe"])
print("processes",a,"with readable path",b,"s",round(time.perf_counter()-t0,2)); print("RAM GB",round(psutil.virtual_memory().total/2**30,1),"free",round(psutil.virtual_memory().available/2**30,1))
