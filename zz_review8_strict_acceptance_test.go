package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Strict acceptance probes for review8's successful-login usability contract.
func review8InstallExpiringRoot(t *testing.T, f *fakeLoginProtocol, base time.Time) {
	t.Helper()
	f.clerkHook = func(w http.ResponseWriter, r *http.Request) bool {
		switch r.URL.Path {
		case "/v1/client":
			w.Header().Add("Set-Cookie", "__client=cookie-client; Path=/; HttpOnly; Max-Age=3600")
			loginTestWriteJSON(w, map[string]any{"client":"test"})
			return true
		case "/v1/client/sessions/sess_test_123/touch":
			generation := review7CookieValue(r.Header.Get("Cookie"), "__client")
			jwt := review7GenerationJWT(t,"user_test_123",generation,base.Add(3*time.Hour).Unix())
			loginTestWriteJSON(w,map[string]any{"response":map[string]any{"last_active_token":map[string]any{"jwt":jwt}}})
			return true
		}
		return false
	}
}

func review8RequireStartupChat(t *testing.T, f *fakeLoginProtocol, now time.Time) {
	t.Helper()
	var chats,mints atomic.Int32
	var chatCookie,chatAuth string
	api:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
		switch r.URL.Path {
		case "/v1/client/sessions/sess_test_123/tokens":
			mints.Add(1)
			generation:=review7CookieValue(r.Header.Get("Cookie"),"__client")
			loginTestWriteJSON(w,map[string]any{"jwt":review7GenerationJWT(t,"user_test_123",generation,now.Add(time.Hour).Unix())})
		case "/v1/client":
			loginTestWriteJSON(w,map[string]any{"response":map[string]any{"sessions":[]any{map[string]any{"id":"sess_test_123","status":"active","user":map[string]any{"id":"user_test_123"}}}}})
		case "/api/app/user/client_attestation/mint":
			generation:=review7CookieValue(r.Header.Get("Cookie"),"__client")
			loginTestWriteJSON(w,map[string]any{"token":"attestation-for-"+generation})
		case "/api/inference/chat/agents/ad-hoc":
			chats.Add(1); chatCookie,chatAuth=r.Header.Get("Cookie"),r.Header.Get("Authorization"); _,_=io.WriteString(w,"ok")
		default: http.NotFound(w,r)
		}
	}))
	defer api.Close()
	upstream:=NewVeniceClient(f.sessionPath,api.URL,api.URL,api.Client())
	upstream.Now=func()time.Time{return now}
	if err:=loadOptionalLoginJar(upstream,f.sessionPath,f.web.URL,api.URL); err!=nil { t.Fatalf("startup rejected successful login: %v",err) }
	body,err:=upstream.Chat(context.Background(),UpstreamRequest{ModelID:"model"})
	if body!=nil {body.Close()}
	if err!=nil {t.Fatalf("Chat rejected successful login: %v",err)}
	cookieGeneration:=review7CookieValue(chatCookie,"__client")
	jwtGeneration:=review7TokenGeneration(t,strings.TrimPrefix(chatAuth,"Bearer "))
	if chats.Load()!=1 || cookieGeneration=="" || cookieGeneration!=jwtGeneration {t.Fatalf("bad successful-login tuple chats=%d cookie=%q jwt=%q",chats.Load(),cookieGeneration,jwtGeneration)}
}

func TestReview8StrictNaturalExpiryDuringPersistenceDirectAnd2FA(t *testing.T) {
	for _,secondFactor:=range []bool{false,true} {
		t.Run(fmt.Sprintf("secondFactor=%v",secondFactor),func(t *testing.T){
			base:=time.Unix(1_800_000_000,0)
			current:=base
			f:=newFakeLoginProtocol(t)
			if secondFactor {f.factors=[]map[string]any{{"strategy":"totp"}}}
			review8InstallExpiringRoot(t,f,base)
			cfg:=f.config(); cfg.Now=func()time.Time{return current}
			login,err:=NewClerkLogin(cfg); if err!=nil {t.Fatal(err)}
			var oldSession,oldJar,pendingBefore review6LoginFileState
			pendingPath:=""
			if secondFactor {
				result,loginErr:=login.Login(context.Background(),"person@example.test","test-password-not-a-real-credential")
				if loginErr!=nil || result.Status!=LoginStatusNeedsSecondFactor {t.Fatalf("pending result=%q err=%v",result.Status,loginErr)}
				pendingPath=result.PendingStatePath
				pendingBefore=review6ReadLoginFileState(t,pendingPath)
				oldSession,oldJar=review6SeedPriorLoginFiles(t,f,0o640)
				login,err=NewClerkLogin(cfg); if err!=nil {t.Fatal(err)}
			} else {oldSession,oldJar=review6SeedPriorLoginFiles(t,f,0o640)}
			login.saveJar=func(path string)error{current=base.Add(2*time.Hour);return login.saveCookieJarFile(path)}
			var result LoginResult
			if secondFactor {result,err=login.CompleteLogin(context.Background(),"123456")} else {result,err=login.Login(context.Background(),"person@example.test","test-password-not-a-real-credential")}
			fmt.Printf("REVIEW8 STRICT EXPIRY secondFactor=%v result=%q err=%v\n",secondFactor,result.Status,err)
			if err==nil && result.Status==LoginStatusSuccess {
				// A successful result must be usable. This is the acceptance assertion,
				// not merely a print-only observation of a later rejection.
				review8RequireStartupChat(t,f,current)
				return
			}
			if err==nil {t.Fatalf("unexpected non-success result without error: %q",result.Status)}
			review6RequireLoginFileState(t,f.sessionPath,oldSession)
			review6RequireLoginFileState(t,f.sessionPath+".cookies.json",oldJar)
			if secondFactor {review6RequireLoginFileState(t,pendingPath,pendingBefore)}
		})
	}
}

func TestReview8StrictAncillaryRotationGenerationTuple(t *testing.T) {
	for _,secondFactor:=range []bool{false,true} {
		t.Run(fmt.Sprintf("secondFactor=%v",secondFactor),func(t *testing.T){
			now:=time.Unix(1_800_000_000,0)
			f:=newFakeLoginProtocol(t)
			if secondFactor {f.factors=[]map[string]any{{"strategy":"totp"}}}
			f.clerkHook=func(w http.ResponseWriter,r *http.Request)bool{
				if r.URL.Path!="/v1/client/sessions/sess_test_123/touch" {return false}
				generation:=review7CookieValue(r.Header.Get("Cookie"),"__client")
				w.Header().Add("Set-Cookie","clerk_ancillary=rotated; Domain=127.0.0.1; Path=/v1; HttpOnly; Max-Age=7200")
				jwt:=review7GenerationJWT(t,"user_test_123",generation,now.Add(time.Hour).Unix())
				loginTestWriteJSON(w,map[string]any{"response":map[string]any{"last_active_token":map[string]any{"jwt":jwt}}})
				return true
			}
			cfg:=f.config();cfg.Now=func()time.Time{return now}
			login,err:=NewClerkLogin(cfg);if err!=nil{t.Fatal(err)}
			var result LoginResult
			if secondFactor {
				result,err=login.Login(context.Background(),"person@example.test","test-password-not-a-real-credential")
				if err!=nil || result.Status!=LoginStatusNeedsSecondFactor{t.Fatalf("pending result=%q err=%v",result.Status,err)}
				login,err=NewClerkLogin(cfg);if err!=nil{t.Fatal(err)}
				result,err=login.CompleteLogin(context.Background(),"123456")
			} else {result,err=login.Login(context.Background(),"person@example.test","test-password-not-a-real-credential")}
			if err!=nil || result.Status!=LoginStatusSuccess{t.Fatalf("ancillary rotation login result=%q err=%v",result.Status,err)}
			saved,err:=LoadSession(f.sessionPath);if err!=nil{t.Fatal(err)}
			if got:=review7TokenGeneration(t,saved.Access);got!=saved.Client{t.Fatalf("saved mismatch cookie=%q jwt=%q",saved.Client,got)}
			data,err:=os.ReadFile(f.sessionPath+".cookies.json");if err!=nil{t.Fatal(err)}
			var jar LoginCookieJar;if err:=json.Unmarshal(data,&jar);err!=nil{t.Fatal(err)}
			found:=false
			for _,cookie:=range jar.Cookies{if cookie.Name=="clerk_ancillary" && cookie.Value=="rotated"{found=true}}
			if !found{t.Fatal("ancillary rotation not persisted")}
			review8RequireStartupChat(t,f,now)
			fmt.Printf("REVIEW8 STRICT ANCILLARY secondFactor=%v tuple=matched rotation=persisted\n",secondFactor)
		})
	}
}
