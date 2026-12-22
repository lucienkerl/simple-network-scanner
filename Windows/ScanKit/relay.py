import sys,os,socket,select,base64,time,ipaddress
net=ipaddress.ip_network(sys.argv[1])
own=[a for a in sys.argv[2:] if ipaddress.ip_address(a) in net]
if not own: sys.exit(0)
s=[]
for i in (0,1):
    x=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    x.setsockopt(socket.IPPROTO_IP,socket.IP_MULTICAST_IF,socket.inet_aton(own[0]))
    x.setsockopt(socket.IPPROTO_IP,socket.IP_MULTICAST_TTL,255)
    x.bind((own[0],0))
    s.append(x)
os.write(1,b"P\n")
end=time.time()+60
b=b""
while time.time()<end:
    r=select.select([0]+s,[],[],1)[0]
    if 0 in r:
        d=os.read(0,65536)
        if not d: break
        b+=d
        while b"\n" in b:
            l,b=b.split(b"\n",1)
            p=l.decode().split()
            try: s[int(p[0])].sendto(base64.b64decode(p[3]),(p[1],int(p[2])))
            except Exception: pass
    for i in (0,1):
        if s[i] in r:
            try: d,a=s[i].recvfrom(9000)
            except OSError: continue
            if len(d)<2900: os.write(1,("D %d %s %s\n"%(i,a[0],base64.b64encode(d).decode())).encode())
