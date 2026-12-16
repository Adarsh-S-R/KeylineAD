package collector

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestProbeCertSrvNTLM(t *testing.T) {
	ntlmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("WWW-Authenticate", "Negotiate")
		w.Header().Add("WWW-Authenticate", "NTLM")
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer ntlmSrv.Close()

	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer okSrv.Close()

	closedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closedURL := closedSrv.URL
	closedSrv.Close()

	client := ntlmSrv.Client()

	gotNTLM := probeCertSrvNTLM(client, ntlmSrv.URL+"/certsrv/certfnsh.asp")
	if gotNTLM == nil || !*gotNTLM {
		t.Fatalf("expected true for 401 WWW-Authenticate: NTLM, got %v", gotNTLM)
	}

	gotOK := probeCertSrvNTLM(client, okSrv.URL+"/certsrv/certfnsh.asp")
	if gotOK == nil || *gotOK {
		t.Fatalf("expected false for 200 OK, got %v", gotOK)
	}

	gotClosed := probeCertSrvNTLM(client, closedURL+"/certsrv/certfnsh.asp")
	if gotClosed != nil {
		t.Fatalf("expected nil for unreachable endpoint, got %v", *gotClosed)
	}
}
