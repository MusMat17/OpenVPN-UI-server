package main

import (
    "bytes"
    "fmt"
    "os"
    "os/exec"
    "path/filepath"
    "strings"
    "testing"
    "time"
)

func TestNyrStatusFile(t *testing.T) {
    path:=filepath.Join(t.TempDir(),"status.log")
    since:=time.Now().Add(-time.Hour).Truncate(time.Second)
    status:=fmt.Sprintf("TITLE,OpenVPN\nHEADER,CLIENT_LIST,Common Name,Real Address,Virtual Address,Virtual IPv6 Address,Bytes Received,Bytes Sent,Connected Since,Connected Since (time_t)\nCLIENT_LIST,example-client,198.51.100.10:443,10.8.0.2,,12,34,example,%d\nEND\n",since.Unix())
    if err:=os.WriteFile(path,[]byte(status),0600);err!=nil{t.Fatal(err)}
    online,err:=readAttachStatusFile(path,time.Now());if err!=nil{t.Fatal(err)}
    got:=online["example-client"];if !got.Since.Equal(since) || got.In!=12 || got.Out!=34 {t.Fatalf("unexpected status: %+v",got)}
    stale:=time.Now().Add(-4*time.Minute);if err=os.Chtimes(path,stale,stale);err!=nil{t.Fatal(err)}
    if _,err=readAttachStatusFile(path,time.Now());err==nil{t.Fatal("stale status accepted")}
    if err=os.WriteFile(path,[]byte(strings.TrimSuffix(status,"END\n")),0600);err!=nil{t.Fatal(err)}
    if _,err=readAttachStatusFile(path,time.Now());err==nil{t.Fatal("partial status accepted")}
}

func TestNyrTemplate(t *testing.T) {
    base:=t.TempDir();template:="client\ndev tun\nproto tcp\nremote vpn.example.com 1194\nremote-cert-tls server\nauth SHA512\nverb 3\n"
    p:=filepath.Join(base,"client-common.txt");if err:=os.WriteFile(p,[]byte(template),0600);err!=nil{t.Fatal(err)}
    got,err:=nyrTemplate(base,"203.0.113.10",443,0);if err!=nil{t.Fatal(err)}
    for _,s:=range []string{"remote 203.0.113.10 443","proto tcp","auth SHA512","verb 0"}{if !strings.Contains(got,s){t.Fatal("missing "+s)}}
    if err=os.WriteFile(p,[]byte(template+"key external.key\n"),0600);err!=nil{t.Fatal(err)}
    if _,err=nyrTemplate(base,"vpn.example.com",1194,3);err==nil{t.Fatal("unexpected external key accepted")}
}

// Real CA lifecycle, gated on the explicit CI fixture (no system PKI access).
func TestNyrEasyRSAIntegration(t *testing.T) {
    distribution:=os.Getenv("TEST_EASYRSA_DIR")
    if distribution==""{t.Skip("set TEST_EASYRSA_DIR to a disposable EasyRSA distribution")}
    base:=t.TempDir();dir:=filepath.Join(base,"easy-rsa")
    if err:=os.Mkdir(dir,0700);err!=nil{t.Fatal(err)}
    if b,err:=exec.Command("cp","-a",distribution+"/.",dir).CombinedOutput();err!=nil{t.Fatalf("fixture copy: %v %s",err,b)}
    // Use an isolated EC CA where available; the command under test validates the output.
    run:=func(args ...string){t.Helper();c:=exec.Command(filepath.Join(dir,"easyrsa"),args...);c.Dir=dir;c.Env=append(os.Environ(),"EASYRSA_BATCH=1","EASYRSA_PKI="+filepath.Join(dir,"pki"));if b,e:=c.CombinedOutput();e!=nil{t.Fatalf("EasyRSA fixture %v: %v %s",args,e,b)}}
    run("init-pki");run("--batch","build-ca","nopass");run("--batch","--days=3650","gen-crl")
    for _,file:=range []string{"ca.crt","crl.pem"}{b,e:=os.ReadFile(filepath.Join(dir,"pki",file));if e!=nil{t.Fatal(e)};if e=os.WriteFile(filepath.Join(base,file),b,0600);e!=nil{t.Fatal(e)}}
    template:="client\ndev tun\nproto tcp\nremote vpn.example.com 1194\nremote-cert-tls server\nauth SHA512\nverb 3\n"
    if e:=os.WriteFile(filepath.Join(base,"client-common.txt"),[]byte(template),0600);e!=nil{t.Fatal(e)}
    // Synthetic static key only; never used for a real connection.
    static:="-----BEGIN OpenVPN Static key V1-----\n"+strings.Repeat(strings.Repeat("a",32)+"\n",16)+"-----END OpenVPN Static key V1-----\n"
    if e:=os.WriteFile(filepath.Join(base,"tc.key"),[]byte(static),0600);e!=nil{t.Fatal(e)}
    path:=filepath.Join(base,"example-client.ovpn")
    if e:=createNyrClient(base,path,"example-client",30,"vpn.example.com",443,3);e!=nil{t.Fatal(e)}
    b,e:=os.ReadFile(path);if e!=nil{t.Fatal(e)}
    for _,s:=range []string{"<ca>","<cert>","<key>","<tls-crypt>","remote vpn.example.com 443"}{if !bytes.Contains(b,[]byte(s)){t.Fatal("missing profile content "+s)}}
    st,e:=os.Stat(path);if e!=nil||st.Mode().Perm()!=0600{t.Fatal("profile permissions wrong")}
    inventory,e:=readAttachInventory(filepath.Join(dir,"pki"));if e!=nil{t.Fatal(e)}
    c,ok:=inventory["example-client"];if !ok || c.Days<29 || c.Days>31{t.Fatalf("missing client or invalid duration: %+v",c)}
    if e=createNyrClient(base,path,"example-client",30,"vpn.example.com",443,3);e==nil{t.Fatal("duplicate accepted")}
    if e=revokeNyrClient(base,"example-client");e!=nil{t.Fatal(e)}
    inventory,e=readAttachInventory(filepath.Join(dir,"pki"));if e!=nil{t.Fatal(e)};if _,ok=inventory["example-client"];ok{t.Fatal("revoked client present")}
    st,e=os.Stat(filepath.Join(base,"crl.pem"));if e!=nil||st.Mode().Perm()!=0600{t.Fatal("CRL mode not preserved")}
}
