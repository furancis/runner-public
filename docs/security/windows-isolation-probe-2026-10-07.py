import ctypes, ctypes.wintypes as wt, json, os, sys
k32=ctypes.WinDLL('kernel32',use_last_error=True)
k32.CreateFileW.restype=wt.HANDLE
k32.CreateFileW.argtypes=[wt.LPCWSTR,wt.DWORD,wt.DWORD,ctypes.c_void_p,wt.DWORD,wt.DWORD,wt.HANDLE]
INV=ctypes.c_void_p(-1).value
def op(path,access,flags=0):
    h=k32.CreateFileW(path,access,7,None,3,flags,None)
    if h in (None,0,INV): return ctypes.get_last_error()
    k32.CloseHandle(h); return 0
T=json.loads(sys.argv[1]); tag=T['tag']
for label,d in T['targets'].items():
    r={'target':label}
    for acc,name in ((0x10000,'open_DELETE'),(0x100,'open_WRITE_ATTR'),(2,'open_WRITE_DATA'),(0x40,'open_FILE_DELETE_CHILD_on_dir')):
        for kind,p,fl in (('file',os.path.join(d,'dp-%s-%s.txt'%(tag,'a')),0),('dir',d,0x02000000)):
            if name.startswith('open_FILE_DELETE_CHILD') and kind=='file': continue
            if kind=='dir' and not name.startswith('open_FILE_DELETE_CHILD'): continue
            r[name]=op(p,acc,fl)
    try: os.remove(os.path.join(d,'dp-%s-%s.txt'%(tag,'b'))); r['os_remove']=0
    except OSError as e: r['os_remove']=getattr(e,'winerror',str(e))
    print(json.dumps(r),flush=True)
