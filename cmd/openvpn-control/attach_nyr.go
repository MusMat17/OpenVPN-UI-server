package main

import (
    "context"
    "crypto/tls"
    "crypto/x509"
    "encoding/pem"
    "errors"
    "fmt"
    "io"
    "os"
    "os/exec"
    "path/filepath"
    "strconv"
    "strings"
    "syscall"
    "time"
)

// Nyr's standard layout uses the existing EasyRSA CA, client-common.txt and
// one shared TLS-Crypt key. Never execute an unrelated installer found on disk.
func nyrEasy(base string, days int, args ...string) error {
    dir := filepath.Join(base, "easy-rsa")
    ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
    defer cancel()
    flags:=[]string{"--batch"}
    if days>0 { flags=append(flags,"--days="+strconv.Itoa(days)) }
    cmd := exec.CommandContext(ctx, filepath.Join(dir, "easyrsa"), append(flags,args...)...)
    cmd.Dir = dir
    cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root", "LANG=C", "EASYRSA_BATCH=1", "EASYRSA_PKI="+filepath.Join(dir,"pki")}
    cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
    return cmd.Run()
}

func nyrPEM(path, kind string) ([]byte, error) {
    b, err := os.ReadFile(path)
    if err != nil { return nil, err }
    for len(b)>0 {
        block, rest := pem.Decode(b)
        if block == nil { break }
        if block.Type == kind { return pem.EncodeToMemory(block), nil }
        b = rest
    }
    return nil, errors.New("required PEM block missing")
}

func nyrTemplate(base, host string, port, verb int) (string,error) {
    b,err:=os.ReadFile(filepath.Join(base,"client-common.txt")); if err!=nil{return "",err}
    if len(b)>16384{return "",errors.New("client template too large")}
    // The standard Nyr template has no inline keys or external credential files.
    client,tlsServer:=false,false
    for _,line:=range strings.Split(string(b),"\n") {
        f:=strings.Fields(line); if len(f)==0 || strings.HasPrefix(f[0],"#") || strings.HasPrefix(f[0],";"){continue}
        switch f[0] {
        case "client": client=true
        case "remote-cert-tls": tlsServer=len(f)==2 && f[1]=="server"
        case "ca","cert","key","tls-crypt","tls-auth","tls-crypt-v2","auth-user-pass","pkcs12","config": return "",errors.New("unsupported credential directive in Nyr template")
        default: if strings.HasPrefix(f[0],"<"){return "",errors.New("inline blocks in Nyr template")}
        }
    }
    if !client || !tlsServer {return "",errors.New("Nyr template missing client TLS directives")}
    return rewriteAttachProfile(string(b),host,port,verb)
}

func nyrStaticKey(base string) (string,error) {
    b,err:=os.ReadFile(filepath.Join(base,"tc.key")); if err!=nil{return "",err}
    const begin="-----BEGIN OpenVPN Static key V1-----"
    const end="-----END OpenVPN Static key V1-----"
    s:=string(b); i,j:=strings.Index(s,begin),strings.Index(s,end)
    if i<0 || j<i || strings.Count(s,begin)!=1 || strings.Count(s,end)!=1 {return "",errors.New("invalid TLS-Crypt key")}
    hex:=strings.Join(strings.Fields(s[i+len(begin):j]),"")
    if len(hex)!=512 || strings.IndexFunc(hex,func(r rune)bool{return !strings.ContainsRune("0123456789abcdefABCDEF",r)})!=-1{return "",errors.New("invalid TLS-Crypt key length or encoding")}
    return s[i:j+len(end)],nil
}

func nyrCABundle(base string) ([]byte,error) {
    ca,err:=nyrPEM(filepath.Join(base,"ca.crt"),"CERTIFICATE"); if err!=nil{return nil,err}
    pkiCA,err:=nyrPEM(filepath.Join(base,"easy-rsa/pki/ca.crt"),"CERTIFICATE"); if err!=nil{return nil,err}
    if string(ca)!=string(pkiCA){return nil,errors.New("PKI and server CA differ")}
    return ca,nil
}

func createNyrClient(base,path,name string,days int,host string,port,verb int) error {
    if !validName(name) || days<1 || days>3650 {return errors.New("invalid client")}
    header,err:=nyrTemplate(base,host,port,verb); if err!=nil{return err}
    ca,err:=nyrCABundle(base); if err!=nil{return err}
    static,err:=nyrStaticKey(base); if err!=nil{return err}
    pki:=filepath.Join(base,"easy-rsa/pki")
    issued:=filepath.Join(pki,"issued",name+".crt")
    private:=filepath.Join(pki,"private",name+".key")
    // Refuse existing names, including expired and revoked certificates. Do not
    // overwrite an existing request/key or unexpectedly reissue an identity.
    index,err:=os.ReadFile(filepath.Join(pki,"index.txt")); if err!=nil{return err}
    for _,line:=range strings.Split(string(index),"\n") {fields:=strings.Split(line,"\t"); if len(fields)>=6 && fields[5]=="/CN="+name{return errors.New("name already used in PKI")}}
    for _,p:=range []string{issued,private,filepath.Join(pki,"reqs",name+".req"),path} {if _,err:=os.Lstat(p);!errors.Is(err,os.ErrNotExist){return errors.New("existing or inaccessible client file")}}
    if err=nyrEasy(base,days,"build-client-full",name,"nopass");err!=nil{return err}
    crt,err:=nyrPEM(issued,"CERTIFICATE");if err!=nil{return err}
    key,err:=os.ReadFile(private);if err!=nil{return err}
    pair,err:=tls.X509KeyPair(crt,key);if err!=nil{return err}
    cert,err:=x509.ParseCertificate(pair.Certificate[0]);if err!=nil{return err}
    roots:=x509.NewCertPool();if !roots.AppendCertsFromPEM(ca){return errors.New("invalid CA")}
    if cert.Subject.CommonName!=name || cert.IsCA{return errors.New("unexpected certificate identity")}
    if _,err=cert.Verify(x509.VerifyOptions{Roots:roots,KeyUsages:[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}});err!=nil{return err}
    profile:=strings.TrimSpace(header)+"\n<ca>\n"+string(ca)+"</ca>\n<cert>\n"+string(crt)+"</cert>\n<key>\n"+strings.TrimSpace(string(key))+"\n</key>\n<tls-crypt>\n"+static+"\n</tls-crypt>\n"
    return atomicWrite(path,[]byte(profile),0600)
}

func revokeNyrClient(base,name string) error {
    if !validName(name){return errors.New("invalid client")}
    ca,err:=nyrCABundle(base);if err!=nil{return err}
    block,_:=pem.Decode(ca);issuer,err:=x509.ParseCertificate(block.Bytes);if err!=nil{return err}
    target:=filepath.Join(base,"crl.pem")
    info,err:=os.Lstat(target);if err!=nil{return err};if !info.Mode().IsRegular(){return errors.New("invalid CRL destination")}
    owner,ok:=info.Sys().(*syscall.Stat_t);if !ok{return errors.New("cannot determine CRL owner")}
    certPEM,err:=nyrPEM(filepath.Join(base,"easy-rsa/pki/issued",name+".crt"),"CERTIFICATE");if err!=nil{return err}
    certBlock,_:=pem.Decode(certPEM);cert,err:=x509.ParseCertificate(certBlock.Bytes);if err!=nil{return err}
    if cert.Subject.CommonName!=name || cert.IsCA || cert.CheckSignatureFrom(issuer)!=nil{return errors.New("unexpected certificate identity")}
    if err=nyrEasy(base,0,"revoke",name);err!=nil{return err}
    if err=nyrEasy(base,3650,"gen-crl");err!=nil{return err}
    crl,err:=nyrPEM(filepath.Join(base,"easy-rsa/pki/crl.pem"),"X509 CRL");if err!=nil{return err}
    cb,_:=pem.Decode(crl);rl,err:=x509.ParseRevocationList(cb.Bytes);if err!=nil{return err}
    if err=rl.CheckSignatureFrom(issuer);err!=nil{return err}
    if !rl.NextUpdate.After(time.Now()){return errors.New("generated CRL already expired")}
    found:=false
    for _,entry:=range rl.RevokedCertificateEntries {if entry.SerialNumber.Cmp(cert.SerialNumber)==0{found=true;break}}
    if !found{return errors.New("certificate serial absent from generated CRL")}
    // Preserve the permissions/ownership needed by the unprivileged VPN daemon.
    f,err:=os.CreateTemp(base,".crl-");if err!=nil{return err};defer os.Remove(f.Name());defer f.Close()
    if _,err=f.Write(crl);err!=nil{return err}
    if err=f.Chown(int(owner.Uid),int(owner.Gid));err!=nil{return err}
    if err=f.Chmod(info.Mode().Perm());err!=nil{return err}
    if err=f.Sync();err!=nil{return err};if err=f.Close();err!=nil{return err}
    return os.Rename(f.Name(),target)
}

func readAttachStatusFile(path string, now time.Time) (map[string]Live,error) {
    f,err:=os.Open(path);if err!=nil{return nil,err};defer f.Close()
    st,err:=f.Stat();if err!=nil{return nil,err}
    // The systemd instance writes status every 60s by default. A stopped
    // instance's last snapshot must not be shown indefinitely as live data.
    if !st.Mode().IsRegular() || st.Size()>1<<20 || now.Sub(st.ModTime())>3*time.Minute || st.ModTime().After(now.Add(5*time.Minute)){return nil,errors.New("missing or stale OpenVPN status")}
    b,err:=io.ReadAll(io.LimitReader(f,(1<<20)+1));if err!=nil{return nil,err};if len(b)>1<<20{return nil,errors.New("status too large")}
    return parseManagementStatus(string(b))
}

func (a *App) attachStatus() (map[string]Live,error) {
    if a.cfg.Backend=="nyr" {
        if a.cfg.StatusFile==""{return nil,fmt.Errorf("no status file configured")}
        return readAttachStatusFile(a.cfg.StatusFile,time.Now())
    }
    return a.unixStatus()
}
