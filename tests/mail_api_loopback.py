"""Linked CLI HTTPS fixture; no real endpoints, identity, mailbox or OS trust changes."""
import http.server, json, os, pathlib, ssl, socketserver, subprocess, sys, tempfile, threading
BIN = str(pathlib.Path(sys.argv[1]).resolve())
SUCCESS = b"""<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages" xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types"><s:Body><m:GetFolderResponse><m:ResponseMessages><m:GetFolderResponseMessage ResponseClass="Success"><m:ResponseCode>NoError</m:ResponseCode><m:Folders><t:Folder><t:FolderId Id="not-real"/></t:Folder></m:Folders></m:GetFolderResponseMessage></m:ResponseMessages></m:GetFolderResponse></s:Body></s:Envelope>"""
CORE="urn:ietf:params:jmap:core";MAIL="urn:ietf:params:jmap:mail"
class Fixture(http.server.BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def answer(self):
        n = int(self.headers.get("Content-Length",0))
        body = self.rfile.read(n)
        self.server.calls.append((self.path,self.command,self.headers.get('Authorization'),body))
        status, response=200,b""
        if self.path=='/redirect':
            self.send_response(302);self.send_header("Location","/forbidden");self.end_headers();return
        if self.path=='/session':
            response=json.dumps({"apiUrl":"https://example.invalid/no-follow","capabilities":{CORE:{},MAIL:{}},"accounts":{"fixture":{"accountCapabilities":{MAIL:{}}}}}).encode()
        elif self.path in ('/session-method','/session-error'):
            suffix='/method-error' if self.path=='/session-error' else '/method'
            response=json.dumps({"apiUrl":f"https://localhost:{self.server.server_port}"+suffix,"capabilities":{CORE:{},MAIL:{}},"primaryAccounts":{MAIL:"primary"},"accounts":{ "alternate":{"accountCapabilities":{MAIL:{}}},"primary":{"accountCapabilities":{MAIL:{}}}}}).encode()
        elif self.path in ('/method','/method-error'):
            method="error" if self.path=='/method-error' else "Mailbox/get"
            response=json.dumps({"sessionState":"fixture-state","methodResponses":[[method,{"accountId":"primary","state":"mailbox-state","list":[],"notFound":[]},"ecc-probe"]]}).encode()
        elif self.path=='/v1.0/me/mailFolders/inbox?$select=id':
            response=b'{"id":"not-real"}'
        elif self.path=='/ews': response=SUCCESS
        elif self.path=='/denied': response=SUCCESS.replace(b'NoError',b'ErrorAccessDenied')
        elif self.path=='/large': response=b"x"*65537
        else: status=403
        self.send_response(status);self.send_header("Content-Length",str(len(response)));self.end_headers();self.wfile.write(response)
    do_GET=do_POST=answer
class GraphLoopback(socketserver.StreamRequestHandler):
    """Terminate CONNECT locally; never open an upstream socket."""
    def handle(self):
        target = self.rfile.readline(4096)
        if target.split()[:2] != [b'CONNECT', b'graph.microsoft.com:443']:
            return
        while self.rfile.readline(4096) not in (b'\r\n', b''):
            pass
        self.wfile.write(b'HTTP/1.1 200 Connection Established\r\n\r\n')
        self.wfile.flush()
        with self.server.tls.wrap_socket(self.request, server_side=True) as tunnel:
            Fixture(tunnel, self.client_address, self.server)

with tempfile.TemporaryDirectory() as td:
    d=pathlib.Path(td)
    subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=localhost","-addext","subjectAltName=DNS:localhost,DNS:graph.microsoft.com","-keyout",str(d/'key'),"-out",str(d/'cert')],check=True,capture_output=True)
    s=http.server.ThreadingHTTPServer(('127.0.0.1',0),Fixture);s.calls=[]
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(d/'cert',d/'key');s.socket=ctx.wrap_socket(s.socket,server_side=True)
    threading.Thread(target=s.serve_forever,daemon=True).start()
    try:
        cases=[('jmap','session',0),('ews','ews',0),('ews','denied',1),('jmap','redirect',1),('jmap','large',1),('jmap','forbidden',1)]
        token="fixture-not-a-credential"
        for kind,path,expected in cases:
            r=subprocess.run([BIN,'mail-api',kind,'--endpoint',f'https://localhost:{s.server_port}/{path}','--token-stdin'],input=token,text=True,cwd=d,capture_output=True,env={**os.environ,'SSL_CERT_FILE':str(d/'cert'),'NO_PROXY':'localhost','no_proxy':'localhost'},timeout=12)
            assert r.returncode==expected,(kind,path,r.returncode,r.stdout,r.stderr)
            assert token not in r.stdout+r.stderr and 'not-real' not in r.stdout+r.stderr
        assert len(s.calls)==len(cases),s.calls
        assert all(x[2]=='Bearer '+token for x in s.calls)
        assert s.calls[1][1]=='POST' and b'GetFolder' in s.calls[1][3] and b'IdOnly' in s.calls[1][3]
        for path,expected in [('session-method',0),('session-error',1),('session',1)]:
            s.calls.clear()
            proc=subprocess.run([BIN,'mail-api','jmap','--endpoint',f'https://localhost:{s.server_port}/{path}','--token-stdin','--jmap-method'],input=token,text=True,cwd=d,capture_output=True,env={**os.environ,'SSL_CERT_FILE':str(d/'cert'),'NO_PROXY':'localhost','no_proxy':'localhost'},timeout=12)
            assert proc.returncode==expected,(proc.stdout,proc.stderr)
            assert token not in proc.stdout+proc.stderr
            if path=='session':
                assert len(s.calls)==1 and 'origin differs' in proc.stderr, s.calls
            else:
                assert len(s.calls)==2 and s.calls[1][1:3]==('POST','Bearer '+token)
                assert json.loads(s.calls[1][3])=={"using":[CORE,MAIL],"methodCalls":[["Mailbox/get",{"accountId":"primary","ids":[],"properties":["id"]},"ecc-probe"]]}
        with socketserver.TCPServer(('127.0.0.1',0),GraphLoopback) as graph:
            graph.calls=[];graph.tls=ctx
            threading.Thread(target=graph.serve_forever,daemon=True).start()
            try:
                proxy=f'http://127.0.0.1:{graph.server_address[1]}'
                env={**os.environ,'SSL_CERT_FILE':str(d/'cert'),'HTTPS_PROXY':proxy,
                     'https_proxy':proxy,'NO_PROXY':'','no_proxy':''}
                r=subprocess.run([BIN,'mail-api','graph','--token-stdin'],input=token,
                                 text=True,cwd=d,capture_output=True,env=env,timeout=12)
                assert r.returncode==0,(r.stdout,r.stderr)
                assert graph.calls==[('/v1.0/me/mailFolders/inbox?$select=id','GET','Bearer '+token,b'')]
                assert token not in r.stdout+r.stderr and 'not-real' not in r.stdout+r.stderr
            finally:graph.shutdown()
        print('10 linked CLI HTTPS loopback cases passed, including Graph fixed URL; no upstream sockets needed.')
    finally:s.shutdown();s.server_close()
