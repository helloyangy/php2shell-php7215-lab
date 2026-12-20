# dbg5.py -- WoW64 debugger: s_open + zend_mm_safe_error + url_encode
#   php7ts+0x174690  S_OPEN (prints param_1 and *mod_data)
#   php7ts+0x40e892  zend_mm_safe_error (limit,size,return chain)
#   php7ts+0x217130  php_url_encode (val,len)
import ctypes, ctypes.wintypes as wt, struct, sys, time
k32=ctypes.WinDLL("kernel32",use_last_error=True)
DBG_CONTINUE=0x10002; DBG_EXCEPTION_NOT_HANDLED=0x80010001
CREATE_PROCESS=3; EXIT_PROCESS=5; LOAD_DLL=6
EXCEPTION_DEBUG_EVENT=1; EXCEPTION_BREAKPOINT=0x80000003; EXCEPTION_SINGLE_STEP=0x80000004
THREAD_GET_CONTEXT=0x8; THREAD_SET_CONTEXT=0x10; THREAD_QUERY_INFORMATION=0x40
k32.WaitForDebugEvent.argtypes=[ctypes.c_void_p,wt.DWORD]; k32.WaitForDebugEvent.restype=wt.BOOL
k32.ContinueDebugEvent.argtypes=[wt.DWORD,wt.DWORD,wt.DWORD]
k32.OpenThread.argtypes=[wt.DWORD,wt.BOOL,wt.DWORD]; k32.OpenThread.restype=wt.HANDLE
k32.Wow64GetThreadContext.argtypes=[wt.HANDLE,ctypes.c_void_p]
k32.Wow64SetThreadContext.argtypes=[wt.HANDLE,ctypes.c_void_p]
k32.ReadProcessMemory.argtypes=[wt.HANDLE,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_size_t,ctypes.POINTER(ctypes.c_size_t)]
k32.WriteProcessMemory.argtypes=[wt.HANDLE,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_size_t,ctypes.POINTER(ctypes.c_size_t)]
k32.GetFinalPathNameByHandleW.argtypes=[wt.HANDLE,wt.LPWSTR,wt.DWORD,wt.DWORD]; k32.GetFinalPathNameByHandleW.restype=wt.DWORD
def rd(h,a,n):
    buf=ctypes.create_string_buffer(n); got=ctypes.c_size_t()
    if not k32.ReadProcessMemory(h,ctypes.c_void_p(a),buf,n,ctypes.byref(got)): return b""
    return buf.raw[:got.value]
def u32(b,off,d=0):
    return struct.unpack_from("<I",b,off)[0] if len(b)>=off+4 else d
def pagedesc(h,a):
    if not (0x10000 < a < 0x7fffffff):
        return ""
    chunk=a & ~0x1fffff; page=(a-chunk)>>12
    v=u32(rd(h,chunk+0x150+4*page,4),0)
    if v==0: kind="FRUN"
    elif v & 0xC0000000==0x40000000: kind="LRUN"
    elif v & 0xC0000000==0x80000000: kind="SRUN"
    else: kind="?"
    return " page=%d map=0x%08x(%s bin=%d)"%(page,v,kind,v&0x1f)
def wr(h,a,data):
    got=ctypes.c_size_t(); return bool(k32.WriteProcessMemory(h,ctypes.c_void_p(a),data,len(data),ctypes.byref(got)))
def getctx(tid):
    h=k32.OpenThread(THREAD_GET_CONTEXT|THREAD_SET_CONTEXT|THREAD_QUERY_INFORMATION,False,tid)
    if not h: return None,None
    b=ctypes.create_string_buffer(716); struct.pack_into("<I",b,0,0x00010007)
    if not k32.Wow64GetThreadContext(h,b): k32.CloseHandle(h); return None,None
    return h,b
def ctxvals(b):
    return dict(eip=struct.unpack_from("<I",b,184)[0],esp=struct.unpack_from("<I",b,196)[0],
                ebp=struct.unpack_from("<I",b,180)[0],eax=struct.unpack_from("<I",b,176)[0],
                ebx=struct.unpack_from("<I",b,172)[0],ecx=struct.unpack_from("<I",b,168)[0],
                edx=struct.unpack_from("<I",b,164)[0],eflags=struct.unpack_from("<I",b,192)[0])
def dllname(hf):
    buf=ctypes.create_unicode_buffer(512); n=k32.GetFinalPathNameByHandleW(hf,buf,512,0); return buf.value if n>0 else ""
def main():
    pid=int(sys.argv[1]); secs=float(sys.argv[2]) if len(sys.argv)>2 else 60.0
    if not k32.DebugActiveProcess(pid): print("attach fail",ctypes.get_last_error(),flush=True); return 1
    k32.DebugSetProcessKillOnExit(False); print("attached pid",pid,flush=True)
    ev=ctypes.create_string_buffer(176); hproc=None; base=None; bps={}; waiting=False; tid_ss=None; cur_bp=None
    hits=0; panics=0; ooms=0; gcs=0; mod_ptr=0; excs=0; leakseen=False; f610=0; glob=0; heap_ptr=0
    end=time.time()+secs
    def arm(a):
        ob=rd(hproc,a,1)
        if ob and wr(hproc,a,b"\xcc"): bps[a]=ob; return True
        return False
    def heapdesc(addr):
        if not addr or not (0x10000 < addr < 0x7fffffff):
            return ""
        heap = (addr & ~0x1FFFFF) + 0x40
        hp = rd(hproc, heap, 0xa8)
        if len(hp) < 0xa8:
            return ""
        return " heap=0x%x used=0x%x real=0x%x limit=0x%x" % (
            heap, u32(hp, 0x08), u32(hp, 0x88), u32(hp, 0x90))

    def dumpglob(tag):
        if not glob: return
        gd=rd(hproc,glob,0x140)
        if len(gd)!=0x140: return
        print("   ===GLOB %s (base=0x%x mod_data=+0x2c)==="%(tag,glob),flush=True)
        for o in range(0,0x140,16):
            seg=gd[o:o+16]
            print("   G[+%03x] %s  %s"%(o,seg.hex(),''.join(chr(c) if 32<=c<127 else '.' for c in seg)),flush=True)
        def p(off): return u32(gd,off)
        def pbyte(off): return gd[off] if off < len(gd) else 0
        print("   PSSAVE path=0x%x name=0x%x id=0x%x mod=0x%x mod_data=0x%x status=%d ser=0x%x hsv=%08x type=%x send=%d use_cookie=%d only_cookie=%d len=%x bits=%x" % (
            p(0x00),p(0x04),p(0x08),p(0x24),p(0x2c),p(0x30),p(0xe0),p(0xe8),p(0xf0),p(0x104),pbyte(0xf9),pbyte(0xfa),p(0xfc),p(0x100)),flush=True)
        for off,nm in ((0x00,"save_path"),(0x04,"session_name"),(0x08,"id")):
            q=p(off)
            if 0x10000<q<0x7fffffff:
                raw=rd(hproc,q,48)
                if raw:
                    print("   PS.%s@0x%x rc=%d type=%d len=%d data=%r"%(nm,q,u32(raw,0),u32(raw,4)&0xff,u32(raw,0xc),rd(hproc,q+0x10,min(u32(raw,0xc),40)) if u32(raw,0xc)<0x1000 else b""),flush=True)
    while time.time()<end:
        if not k32.WaitForDebugEvent(ctypes.byref(ev),300): continue
        code=struct.unpack_from("<I",ev,0)[0]; epid=struct.unpack_from("<I",ev,4)[0]; tid=struct.unpack_from("<I",ev,8)[0]
        cont=DBG_CONTINUE
        if code==CREATE_PROCESS:
            hproc=ctypes.c_void_p(struct.unpack_from("<Q",ev,24)[0]).value
            print("CREATE_PROCESS hproc=%x"%hproc,flush=True)
        elif code==LOAD_DLL:
            hf=ctypes.c_void_p(struct.unpack_from("<Q",ev,16)[0]).value; db=struct.unpack_from("<Q",ev,24)[0]; nm=dllname(hf) if hf else ""
            if nm and nm.lower().endswith("php7ts.dll") and base is None:
                base=db; print("php7ts.dll base=0x%x"%base,flush=True)
                print("arm s_open=%r gc=%r oom=%r urlenc=%r panic=%r thunk=%r track=%r reset=%r sc=%r rshut=%r sread=%r zif=%r exec=%r"%(arm(base+0x174690),arm(base+0x40e300),arm(base+0x40e892),arm(base+0x217130),arm(base+0x40e822),arm(base+0x4a610),arm(base+0x178b80),arm(base+0x177c00),arm(base+0x178cf0),arm(base+0x1796c0),arm(base+0x1748b0),arm(base+0x1c9050),arm(base+0x1c9be0)),flush=True)
        elif code==EXCEPTION_DEBUG_EVENT:
            ecode=struct.unpack_from("<I",ev,16)[0]; eaddr=struct.unpack_from("<Q",ev,32)[0]&0xFFFFFFFF
            if ecode in (EXCEPTION_BREAKPOINT,0x4000001F) and (not waiting) and eaddr in bps and hproc:
                h,b=getctx(tid)
                if b is not None:
                    v=ctxvals(b); esp=v["esp"]
                    if eaddr==base+0x1c9050:
                        ed=struct.unpack_from("<I",rd(hproc,esp+4,4),0)[0]
                        rv=struct.unpack_from("<I",rd(hproc,esp+8,4),0)[0]
                        ret=struct.unpack_from("<I",rd(hproc,esp,4),0)[0]
                        print("ZIF_SYSTEM tid=%d ed=0x%x rv=0x%x ret=php7ts+0x%x t=%.3f"%(tid,ed,rv,ret-base if base and base<=ret<base+0x600000 else 0,time.time()),flush=True)
                        if 0x10000<ed<0x7fffffff:
                            ebytes=rd(hproc,ed,0x80)
                            print("   edmem="+ebytes.hex(),flush=True)
                            arg=ed+0x30
                            argv=u32(rd(hproc,arg,16),0)
                            print("   argzval=0x%x val=0x%x type=0x%x"%(arg,argv,u32(rd(hproc,arg+8,8),0)),flush=True)
                            if 0x10000<argv<0x7fffffff:
                                sb=rd(hproc,argv,0x40)
                                ln=u32(sb,0x0c)
                                print("   str=0x%x rc=%d type=%d len=%d data=%r"%(argv,u32(sb,0),u32(sb,4)&0xff,ln,rd(hproc,argv+0x10,min(ln,32)) if ln<0x1000 else b""),flush=True)
                    elif eaddr==base+0x1c9be0:
                        ed=struct.unpack_from("<I",rd(hproc,esp+4,4),0)[0]
                        rv=struct.unpack_from("<I",rd(hproc,esp+8,4),0)[0]
                        ret=struct.unpack_from("<I",rd(hproc,esp,4),0)[0]
                        print("PHP_EXEC_EX tid=%d ed=0x%x rv=0x%x ret=php7ts+0x%x"%(tid,ed,rv,ret-base if base and base<=ret<base+0x600000 else 0),flush=True)
                    elif eaddr==base+0x174690:
                        p1=struct.unpack_from("<I",rd(hproc,esp+4,4),0)[0]; mod_ptr=p1
                        glob=p1-0x2c
                        dumpglob("S_OPEN")
                        cur=struct.unpack_from("<I",rd(hproc,p1,4),0)[0]
                        hs=""
                        if heap_ptr:
                            hp=rd(hproc,heap_ptr,0xa8)
                            if len(hp)>=0xa8:
                                hs=" used=0x%x real=0x%x limit=0x%x"%(u32(hp,8),u32(hp,0x88),u32(hp,0x90))
                        print("S_OPEN t=%.3f tid=%d param_1=0x%x mod_data=0x%x%s"%(time.time(),tid,p1,cur,hs),flush=True)
                        raw=rd(hproc,esp,0x100)
                        fr=[]
                        for k in range(4,0x100,4):
                            a=struct.unpack_from("<I",raw,k)[0]
                            if base and base<=a<base+0x600000: fr.append("+%x"% (a-base))
                        print("   frames="+" ".join(fr),flush=True)
                        if cur:
                            st=rd(hproc,cur,0x1c)
                            if len(st)<0x1c: st=st+b"\0"*(0x1c-len(st))
                            print("   struct="+" ".join("%08x"%u32(st,k) for k in range(0,0x1c,4)),flush=True)
                            d0=rd(hproc,cur-0x20,0xa0)
                            for o in range(0,len(d0),16):
                                seg=d0[o:o+16]
                                print("   mem[%+04x] %s  %s"%(o-0x20,seg.hex(),''.join(chr(c) if 32<=c<127 else '.' for c in seg)),flush=True)
                            ch=cur & ~0x1FFFFF
                            hdr=rd(hproc,ch,0x20)
                            fp,ft=struct.unpack_from("<II",hdr,0x0c)
                            print("   chunk@0x%x free_pages=0x%x free_tail=0x%x"%(ch,fp,ft),flush=True)
                            print("   heapslot="+rd(hproc,ch+0x40,0xf0).hex(),flush=True)
                            mm=rd(hproc,ch+0x150,512*4)
                            runs=[]
                            ii=0
                            while ii<512:
                                info=struct.unpack_from("<I",mm,4*ii)[0]
                                if info==0:
                                    jj=ii
                                    while jj<512 and struct.unpack_from("<I",mm,4*jj)[0]==0:
                                        jj+=1
                                    runs.append("F%d+%d"%(ii,jj-ii)); ii=jj
                                elif info & 0x80000000:
                                    runs.append("S%d@%d"%(info&0x1f,ii)); ii+=1
                                else:
                                    nn=info&0x3ff
                                    if nn<1: nn=1
                                    runs.append("L%d@%d"%(nn,ii)); ii+=nn
                            print("   RUNS "+" ".join(runs),flush=True)
                            for pg in (0x5d,0x1c8):
                                mi=struct.unpack_from("<I",rd(hproc,ch+0x150+4*pg,4),0)[0]
                                print("      map[%d]=0x%08x"%(pg,mi),flush=True)
                            for off,nm in ((0,"lastkey"),(4,"basedir")):
                                if len(st)>=off+4:
                                    q=u32(st,off)
                                    if 0x10000<q<0x7fffffff:
                                        bb=rd(hproc,q,40).split(b"\0")[0][:40]
                                        print("   %s@0x%x = %r"%(nm,q,bb),flush=True)
                                        pj=(q-(q&~0x1FFFFF))>>12
                                        mb=rd(hproc,(q&~0x1FFFFF)+0x150+4*pj,4)
                                        if len(mb)==4:
                                            print("      page=%d map=0x%08x"%(pj,u32(mb,0)),flush=True)
                    elif eaddr==base+0x1748b0:
                        ret=u32(rd(hproc,esp,4),0)
                        cur=u32(rd(hproc,mod_ptr,4),0) if mod_ptr else 0
                        idp=u32(rd(hproc,mod_ptr-0x24,4),0) if mod_ptr else 0
                        e8=u32(rd(hproc,mod_ptr+0xbc,4),0) if mod_ptr else 0
                        e8t=u32(rd(hproc,mod_ptr+0xc4,4),0)&0xff if mod_ptr else 0
                        print("S_READ tid=%d ret=+%x id=0x%x mod=0x%x E8=0x%x t=%d"%(tid,ret-base,idp,cur,e8,e8t),flush=True)
                        if 0x10000<e8<0x7fffffff:
                            print("   E8mem="+rd(hproc,e8,32).hex(),flush=True)
                            print("   E8page=%d off=0x%x%s"%(e8>>12&0x1ff,e8&0xfff,pagedesc(hproc,e8)),flush=True)
                    elif eaddr in (base+0x178b80,base+0x177c00,base+0x178cf0,base+0x1796c0):
                        tag={base+0x178b80:"TRACK_INIT",base+0x177c00:"RESET_ID",base+0x178cf0:"SEND_COOKIE",base+0x1796c0:"RSHUTDOWN"}[eaddr]
                        dumpglob(tag)
                        ret=u32(rd(hproc,esp,4),0)
                        cur=u32(rd(hproc,mod_ptr,4),0) if mod_ptr else 0
                        idp=u32(rd(hproc,mod_ptr-0x24,4),0) if mod_ptr else 0
                        e8=u32(rd(hproc,mod_ptr+0xbc,4),0) if mod_ptr else 0
                        e8t=u32(rd(hproc,mod_ptr+0xc4,4),0)&0xff if mod_ptr else 0
                        hs=""
                        if heap_ptr:
                            hp=rd(hproc,heap_ptr,0xa8)
                            if len(hp)>=0xa8:
                                hs=" used=0x%x real=0x%x limit=0x%x"%(u32(hp,8),u32(hp,0x88),u32(hp,0x90))
                        if not hs and cur:
                            hs = heapdesc(cur)
                        elif not hs:
                            hs = heapdesc(e8)
                        print("%s tid=%d ret=+%x id=0x%x mod=0x%x E8=0x%x t=%d%s"%(tag,tid,ret-base,idp,cur,e8,e8t,hs),flush=True)
                        if 0x10000<e8<0x7fffffff:
                            print("   E8mem="+rd(hproc,e8,32).hex(),flush=True)
                            print("   E8map"+pagedesc(hproc,e8),flush=True)
                        if 0x10000<idp<0x7fffffff:
                            b0=rd(hproc,idp,0x20)
                            if len(b0)>=0x20:
                                print("   IDstr=%s len=%d data=%r"%(b0.hex(),u32(b0,0xc),rd(hproc,idp+0x10,40).split(b'\0')[0][:40]),flush=True)
                                print("   IDmap"+pagedesc(hproc,idp),flush=True)
                                print("   IDregion="+rd(hproc,idp-0x20,0x60).hex(),flush=True)
                    elif eaddr==base+0x40e822:
                        panics+=1; ret=u32(rd(hproc,esp,4),0); pl=u32(rd(hproc,esp+4,4),0)
                        print("PANIC#%d tid=%d ret=php7ts+0x%x msg=0x%x %r"%(panics,tid,ret-base,pl,rd(hproc,pl,64).split(b"\0")[0]),flush=True)
                        raw=rd(hproc,esp,0x80)
                        print("   stack="+" ".join("%08x"%struct.unpack_from("<I",raw,k)[0] for k in range(0,0x80,4)),flush=True)
                        if mod_ptr:
                            cur=u32(rd(hproc,mod_ptr,4),0)
                            print("   PS(mod_data)=0x%x"%cur,flush=True)
                            e8=u32(rd(hproc,mod_ptr+0xbc,4),0)
                            e8t=u32(rd(hproc,mod_ptr+0xc4,4),0)&0xff
                            print("   E8=0x%x t=%d"%(e8,e8t),flush=True)
                            if 0x10000<e8<0x7fffffff:
                                print("   E8mem="+rd(hproc,e8,32).hex(),flush=True)
                                print("   E8map"+pagedesc(hproc,e8),flush=True)
                            if cur:
                                st=rd(hproc,cur,0x1c)
                                if len(st)<0x1c: st=st+b"\0"*(0x1c-len(st))
                                print("   struct="+" ".join("%08x"%u32(st,k) for k in range(0,0x1c,4)),flush=True)
                    elif eaddr==base+0x40e892:
                        ooms+=1; ret=u32(rd(hproc,esp,4),0); dumpglob("OOM")
                        lim=u32(rd(hproc,esp+4,4),0)
                        sz=u32(rd(hproc,esp+8,4),0)
                        fb=rd(hproc,v["edx"],48) if v["edx"] else b""
                        fmt=u32(fb,0)
                        fmtb=fb.split(b"\0")[0]
                        print("OOM#%d tid=%d limit=%d size=%d fmt=%r ret=php7ts+0x%x"%(ooms,tid,lim,sz,fmtb,ret-base),flush=True)
                        if mod_ptr:
                            cur=u32(rd(hproc,mod_ptr,4),0)
                            print("   PS(mod_data)=0x%x"%cur,flush=True)
                            e8=u32(rd(hproc,mod_ptr+0xbc,4),0)
                            e8t=u32(rd(hproc,mod_ptr+0xc4,4),0)&0xff
                            print("   E8=0x%x t=%d"%(e8,e8t),flush=True)
                            if 0x10000<e8<0x7fffffff:
                                print("   E8mem="+rd(hproc,e8,32).hex(),flush=True)
                                print("   E8map"+pagedesc(hproc,e8),flush=True)
                            if cur:
                                st=rd(hproc,cur,0x1c)
                                print("   struct="+" ".join("%08x"%struct.unpack_from("<I",st,k)[0] for k in range(0,0x1c,4)),flush=True)
                                for off,nm in ((0,"lastkey"),(4,"basedir")):
                                    if len(st)>=off+4:
                                        q=u32(st,off)
                                        if 0x10000<q<0x7fffffff:
                                            bb=rd(hproc,q,40).split(b"\0")[0][:40]
                                            print("   %s@0x%x = %r"%(nm,q,bb),flush=True)
                        raw=rd(hproc,esp,0x100)
                        for k in range(0,0x100,4):
                            a=struct.unpack_from("<I",raw,k)[0]
                            if base and base<=a<base+0x600000:
                                print("   stack[%02x]=0x%08x php7ts+0x%x"%(k,a,a-base),flush=True)
                    elif eaddr==base+0x40e300:
                        ret=struct.unpack_from("<I",rd(hproc,esp,4),0)[0]
                        heap=struct.unpack_from("<I",rd(hproc,esp+4,4),0)[0]
                        gcs+=1
                        print("GC#%d tid=%d heap=0x%x ret=php7ts+0x%x"%(gcs,tid,heap,ret-base),flush=True)
                        if 0x10000<heap<0x7fffffff:
                            hp=rd(hproc,heap,0xa8)
                            if len(hp)>=0xa8:
                                sz,rs,lim=struct.unpack_from("<I",hp,0x08)[0],struct.unpack_from("<I",hp,0x88)[0],struct.unpack_from("<I",hp,0x90)[0]
                                heap_ptr=heap
                                mc=struct.unpack_from("<I",hp,0x9c)[0]
                                print("   size=0x%x real=0x%x limit=0x%x main_chunk=0x%x"%(sz,rs,lim,mc),flush=True)
                                if 0x10000<mc<0x7fffffff:
                                    hd=rd(hproc,mc,0x20)
                                    print("   chunk free_pages=0x%x free_tail=0x%x"%(struct.unpack_from("<I",hd,0x0c)[0],struct.unpack_from("<I",hd,0x10)[0]),flush=True)
                                    mm=rd(hproc,mc+0x150+4*0x1c0,16)
                                    print("   map[0x1c0..0x1c3]="+" ".join("%08x"%struct.unpack_from("<I",mm,k)[0] for k in range(0,16,4)),flush=True)
                    elif eaddr==base+0x217130:
                        a1=struct.unpack_from("<I",rd(hproc,esp+4,4),0)[0]; a2=struct.unpack_from("<I",rd(hproc,esp+8,4),0)[0]
                        ret=struct.unpack_from("<I",rd(hproc,esp,4),0)[0]; hits+=1
                        idp=u32(rd(hproc,glob+8,4),0) if glob else 0
                        if 0x10000<idp<0x7fffffff:
                            idb=rd(hproc,idp,32)
                            idlen=u32(idb,0xc)
                            print("   URLCALL PS.id=0x%x rc=%d type=%d len=%d data=%r"%(
                                idp,u32(idb,0),u32(idb,4)&0xff,idlen,rd(hproc,idp+0x10,min(idlen,48)) if idlen<0x1000 else b""),flush=True)
                            if idlen>0x100:
                                print("   IDmap"+pagedesc(hproc,idp),flush=True)
                                print("   IDregion="+rd(hproc,idp-0x20,0x60).hex(),flush=True)
                        hs=""
                        if heap_ptr:
                            hp=rd(hproc,heap_ptr,0xa8)
                            if len(hp)>=0xa8:
                                hs=" used=0x%x real=0x%x limit=0x%x"%(u32(hp,8),u32(hp,0x88),u32(hp,0x90))
                        if not hs:
                            modv = u32(rd(hproc,glob+0x2c,4),0) if glob else 0
                            hs = heapdesc(modv)
                        print("HIT#%d tid=%d val=0x%x len=%d ret=php7ts+0x%x%s"%(hits,tid,a1,a2,ret-base,hs),flush=True)
                        if a2>8000: leakseen=True
                        if 0<a2<0x100000 and a1: print("   bytes="+rd(hproc,a1,min(a2,32)).hex(),flush=True)
                        if leakseen and glob:
                            gd=rd(hproc,glob-0x100,0x280)
                            if len(gd)==0x280:
                                for o in range(0,0x280,16):
                                    seg=gd[o:o+16]
                                    print("   GLOB[%+04x] %s  %s"%(o-0x100,seg.hex(),''.join(chr(c) if 32<=c<127 else '.' for c in seg)),flush=True)
                    elif eaddr==base+0x4a610:
                        p=u32(rd(hproc,esp+4,4),0); pv=u32(rd(hproc,p,4),0) if 0x10000<p<0x7fffffff else 0
                        ret=u32(rd(hproc,esp,4),0)
                        f610+=1
                        if leakseen and f610<=10:
                            print("F610#%d tid=%d ret=php7ts+%s p=0x%x *p=0x%x"%(f610,tid,("0x%x"%(ret-base)) if base<=ret<base+0x600000 else "?",p,pv),flush=True)
                            raw=rd(hproc,esp,0x30)
                            print("   stk="+" ".join("%08x"%u32(raw,k) for k in range(0,len(raw),4)),flush=True)
                    orig=bps.pop(eaddr)
                    wr(hproc,eaddr,orig)
                    struct.pack_into("<I",b,184,eaddr)
                    k32.Wow64SetThreadContext(h,b)
                    waiting=False; cur_bp=None
                cont=DBG_CONTINUE
            elif ecode in (EXCEPTION_SINGLE_STEP,0x4000001E) and waiting and tid==tid_ss:
                h,b=getctx(tid)
                if b is not None:
                    v=ctxvals(b); struct.pack_into("<I",b,192,v["eflags"]&~0x100); k32.Wow64SetThreadContext(h,b)
                if cur_bp in bps: wr(hproc,cur_bp,b"\xcc")
                waiting=False; cur_bp=None; cont=DBG_CONTINUE
            else:
                if ecode not in (EXCEPTION_BREAKPOINT,0x4000001F,0x4000001E) and hproc:
                    excs+=1
                    if excs>3:
                        cont=DBG_CONTINUE
                        k32.ContinueDebugEvent(epid,tid,cont)
                        continue
                    h,b=getctx(tid)
                    if b is not None:
                        v=ctxvals(b); esp=v["esp"]
                        try:
                            i0=struct.unpack_from("<Q",ev,48)[0]; i1=struct.unpack_from("<Q",ev,56)[0]
                        except Exception:
                            i0=i1=0
                        print("EXC code=0x%08x addr=0x%08x eip=0x%08x esp=0x%08x ecx=0x%08x edx=0x%08x info0=0x%x info1=0x%x"%(ecode,eaddr,v["eip"],esp,v["ecx"],v["edx"],i0,i1),flush=True)
                        if base and base<=v["eip"]<base+0x600000:
                            print("   eip=php7ts+0x%x"%(v["eip"]-base),flush=True)
                        raw=rd(hproc,esp,0x40)
                        print("   stack="+" ".join("%08x"%struct.unpack_from("<I",raw,k)[0] for k in range(0,len(raw),4)),flush=True)
                        raw2=rd(hproc,esp,0x100)
                        fr=[]
                        for k in range(0,len(raw2),4):
                            a=struct.unpack_from("<I",raw2,k)[0]
                            if base and base<=a<base+0x600000: fr.append("[%02x]+%x"%(k,a-base))
                        print("   frames="+" ".join(fr),flush=True)
                # Pass real faults back to the process. Continuing an access
                # violation with DBG_CONTINUE re-executes the faulting
                # instruction forever and floods the debugger loop.
                cont=DBG_EXCEPTION_NOT_HANDLED
        elif code==EXIT_PROCESS:
            ecode=struct.unpack_from("<I",ev,16)[0]
            print("EXIT_PROCESS pid=%d exitcode=0x%08x t=%.3f"%(epid,ecode,time.time()),flush=True)
        k32.ContinueDebugEvent(epid,tid,cont)
    for a,ob in bps.items():
        if hproc: wr(hproc,a,ob)
    k32.DebugActiveProcessStop(pid)
    print("detached hits=%d ooms=%d gcs=%d excs=%d"%(hits,ooms,gcs,excs),flush=True)
    return 0
if __name__=="__main__": sys.exit(main())

